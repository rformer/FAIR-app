package provision

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/fleet"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
)

const root = "../.."

// --- fakes ---------------------------------------------------------------

// fakeCluster is a cluster that applies objects, reports every workload
// ready, and records what was written.
type fakeCluster struct {
	mu         sync.Mutex
	objs       map[string]map[string]any
	applied    []string // keys, in order
	secrets    *credentials.MemoryStore
	cms        map[string]map[string]string
	deleted    []string
	files      map[string][]byte // pod/path
	forwards   []string
	jobFails   bool
	issuerJWKS []byte
	saTokens   []string // ServiceAccount tokens issued
}

func newFakeCluster(t *testing.T) *fakeCluster {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": "AQAB"}}})
	return &fakeCluster{objs: map[string]map[string]any{}, secrets: credentials.NewMemoryStore(), cms: map[string]map[string]string{},
		files:      map[string][]byte{"keycloak-keystore-x1/out/done": {}, "keycloak-keystore-x1/out/keystore.bcfks": append([]byte{0x30}, bytes.Repeat([]byte{7}, 200)...)},
		issuerJWKS: jwks}
}

func (f *fakeCluster) GetConfigMap(_ context.Context, ns, name string) (map[string]string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.cms[ns+"/"+name]
	return maps.Clone(d), ok, nil
}

func (f *fakeCluster) ApplyConfigMap(_ context.Context, ns, name string, _, data map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cms[ns+"/"+name] = maps.Clone(data)
	return nil
}

func (f *fakeCluster) GetSecret(ctx context.Context, ns, name string) (credentials.Secret, bool, error) {
	return f.secrets.GetSecret(ctx, ns, name)
}
func (f *fakeCluster) CreateSecret(ctx context.Context, s credentials.Secret) error {
	return f.secrets.CreateSecret(ctx, s)
}
func (f *fakeCluster) DeleteSecret(ctx context.Context, ns, name string) error {
	return f.secrets.DeleteSecret(ctx, ns, name)
}

func (f *fakeCluster) Create(_ context.Context, obj map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.objs[key(obj)]; ok {
		return errors.New("exists")
	}
	f.objs[key(obj)] = obj
	return nil
}

func (f *fakeCluster) Apply(_ context.Context, objs []map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range objs {
		if kindOf(o) == "Cluster" && f.objs["MutatingWebhookConfiguration//fair-cnpg-mutating-webhook-configuration"] == nil {
			return errors.New("a Cluster before the operator's webhooks")
		}
		f.objs[key(o)] = o
		f.applied = append(f.applied, key(o))
	}
	return nil
}

func (f *fakeCluster) Get(_ context.Context, _, kind, ns, name string) (map[string]any, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objs[kind+"/"+ns+"/"+name]
	if !ok {
		return nil, false, nil
	}
	c := maps.Clone(o)
	switch kind {
	case "Deployment":
		c["status"] = map[string]any{"availableReplicas": int64(20)}
	case "StatefulSet":
		c["status"] = map[string]any{"readyReplicas": int64(20)}
	case "Cluster":
		c["status"] = map[string]any{"phase": "Cluster in healthy state"}
	case "Job":
		if f.jobFails {
			c["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded"}}}
		}
	}
	return c, true, nil
}

func (f *fakeCluster) Delete(_ context.Context, kind, ns, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objs, kind+"/"+ns+"/"+name)
	f.deleted = append(f.deleted, kind+"/"+ns+"/"+name)
	return nil
}

func (f *fakeCluster) Pod(context.Context, string, string) (preflight.PodState, error) {
	return preflight.PodState{Phase: "Running", IP: "10.1.2.3"}, nil
}

func (f *fakeCluster) Pods(_ context.Context, _, selector string) ([]string, error) {
	if selector == "job-name="+keystoreJob {
		return []string{"keycloak-keystore-x1"}, nil
	}
	return nil, nil
}

func (f *fakeCluster) ReadFile(_ context.Context, _, pod, _, path string, limit int) ([]byte, error) {
	b, ok := f.files[pod+path]
	if !ok {
		return nil, errors.New("no such file")
	}
	if len(b) > limit {
		return nil, errors.New("too large")
	}
	return b, nil
}

func (f *fakeCluster) Forward(_ context.Context, ns, svc string, port int) (string, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forwards = append(f.forwards, fmt.Sprintf("%s/%s:%d", ns, svc, port))
	return "127.0.0.1:40000", func() {}, nil
}

func (f *fakeCluster) ForwardPod(_ context.Context, ns, pod string, port int) (string, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forwards = append(f.forwards, fmt.Sprintf("%s/pod/%s:%d", ns, pod, port))
	return "127.0.0.1:40001", func() {}, nil
}

func (f *fakeCluster) IssuerKeys(context.Context) (string, []byte, error) {
	return "https://kubernetes.default.svc.cluster.local", f.issuerJWKS, nil
}

// ServiceAccountToken issues "jwt|<namespace>/<name>|<audience>" for an
// applied ServiceAccount, recorded in saTokens.
func (f *fakeCluster) ServiceAccountToken(_ context.Context, ns, name, aud string, ttl time.Duration) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objs["ServiceAccount/"+ns+"/"+name] == nil {
		return "", fmt.Errorf("serviceaccounts %q not found", name)
	}
	if ttl < 10*time.Minute {
		return "", errors.New("expiration seconds below 600")
	}
	tok := fmt.Sprintf("jwt|%s/%s|%s|%d", ns, name, aud, len(f.saTokens))
	f.saTokens = append(f.saTokens, tok)
	return tok, nil
}

type fakeBao struct {
	mu     sync.Mutex
	auth   string // the existing auth method at kubernetes/ ("" none)
	writes map[string]map[string]any
}

func (b *fakeBao) Read(_ context.Context, path string) (map[string]any, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch path {
	case "sys/mounts":
		if _, ok := b.writes["sys/mounts/secret"]; ok {
			return map[string]any{"secret/": map[string]any{"type": "kv", "options": map[string]any{"version": "2"}}}, true, nil
		}
		return map[string]any{"sys/": map[string]any{"type": "system"}}, true, nil
	case "sys/auth":
		if b.auth != "" {
			return map[string]any{"kubernetes/": map[string]any{"type": b.auth}}, true, nil
		}
		if w, ok := b.writes["sys/auth/kubernetes"]; ok {
			return map[string]any{"kubernetes/": map[string]any{"type": w["type"]}}, true, nil
		}
		return map[string]any{"token/": map[string]any{"type": "token"}}, true, nil
	}
	return nil, false, nil
}

func (b *fakeBao) Write(_ context.Context, path string, body map[string]any) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.writes == nil {
		b.writes = map[string]map[string]any{}
	}
	b.writes[path] = body
	return nil
}

type fakeBucket struct {
	s    *fakeStores
	name string
}

func (b fakeBucket) CreateBucket(_ context.Context, lock bool) error {
	b.s.mu.Lock()
	defer b.s.mu.Unlock()
	if prev, ok := b.s.buckets[b.name]; ok && prev != lock {
		return errors.New("a bucket of another kind")
	}
	b.s.buckets[b.name] = lock
	return nil
}
func (b fakeBucket) CheckBucket(context.Context) error {
	if lock, ok := b.s.buckets[b.name]; !ok || !lock {
		return errors.New("not write-once")
	}
	return nil
}
func (b fakeBucket) CheckVersioned(context.Context) error {
	if _, ok := b.s.buckets[b.name]; !ok {
		return errors.New("no bucket")
	}
	return nil
}

type fakeStores struct {
	mu      sync.Mutex
	buckets map[string]bool // name -> lock
	users   map[string]string
	owners  map[string]string
	keys    []string // access keys the clients were opened with
}

func (s *fakeStores) Bucket(endpoint, bucket, _, access, _ string, _ []byte) (BucketStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, endpoint+" "+access)
	return fakeBucket{s, bucket}, nil
}
func (s *fakeStores) Accounts(string, string, string, []byte) (Accounts, error) { return s, nil }
func (s *fakeStores) Users(context.Context) ([]string, error) {
	return slices.Sorted(maps.Keys(s.users)), nil
}
func (s *fakeStores) CreateUser(_ context.Context, access, secret string) error {
	if _, ok := s.users[access]; ok {
		return errors.New("user exists")
	}
	s.users[access] = secret
	return nil
}
func (s *fakeStores) SetOwner(_ context.Context, bucket, owner string) error {
	s.owners[bucket] = owner
	return nil
}

type fakeJS struct{ streams map[string]int }

func (j *fakeJS) Ensure(_ context.Context, raw json.RawMessage) (string, error) {
	var c struct {
		Name     string   `json:"name"`
		Subjects []string `json:"subjects"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.Name == "" || len(c.Subjects) == 0 {
		return "", errors.New("bad stream")
	}
	j.streams[c.Name]++
	return c.Name, nil
}

type fakeHelm struct{ runs int }

func (h *fakeHelm) InstallOrUpgrade(_ context.Context, chart string, values map[string]any) (int, error) {
	if chart == "" || values["mode"] == nil {
		return 0, errors.New("no chart or values")
	}
	h.runs++
	return h.runs, nil
}

var errFakeCheck = errors.New("fake: no role check")

type fakeConn struct{ sql []string }

func (c *fakeConn) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	c.sql = append(c.sql, sql)
	return pgconn.CommandTag{}, nil
}
func (c *fakeConn) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, errFakeCheck }

// --- the release ---------------------------------------------------------

var chartOnce struct {
	sync.Once
	dir string
	err error
}

func chartDir(t *testing.T) string {
	t.Helper()
	chartOnce.Do(func() {
		imgs := map[string]string{}
		for _, c := range []string{"iam", "gateway", "posture", "posture-scanner", "fips-probe", "audit", "risk", "notify", "integrate",
			"engine-gate", "engine", fleet.OpenBaoComponent, fleet.FairctlComponent, "pgbackup", "postgres", "nats", "versitygw", "keycloak"} {
			imgs[c] = fleet.DefaultRegistry + "/fair-" + c + "@sha256:" + strings.Repeat("1", 64)
		}
		tp, err := fleet.LoadThirdParty(filepath.Join(root, "deploy/third-party-images.json"))
		if err != nil {
			chartOnce.err = err
			return
		}
		d, err := os.MkdirTemp("", "provision-chart")
		if err != nil {
			chartOnce.err = err
			return
		}
		chartOnce.dir = filepath.Join(d, "chart")
		chartOnce.err = fleet.RenderChart(fleet.ChartOptions{Options: fleet.Options{Release: "v1.2.3", Images: imgs, Deploy: filepath.Join(root, "deploy/k8s"),
			Keys: filepath.Join(root, "deploy/k8s/keys"), Mirror: tp.Mirror(fleet.DefaultRegistry + "/mirror")}, Hooks: filepath.Join(root, "deploy/k8s/hooks"),
			Bundled: filepath.Join(root, "deploy/bundled")}, chartOnce.dir)
	})
	if chartOnce.err != nil {
		t.Fatal(chartOnce.err)
	}
	return chartOnce.dir
}

// decisions are the documented example (brought PostgreSQL, store and
// OpenBao) with doc's replacements, its files written beside it.
func decisions(t *testing.T, r ...string) *installer.Decisions {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "docs/formats/fair-install-decisions-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = s[strings.Index(s, "## Example\n```yaml\n")+len("## Example\n```yaml\n"):]
	s = s[:strings.Index(s, "```")]
	s = strings.NewReplacer(r...).Replace(s)
	dir := t.TempDir()
	for name, content := range map[string]string{ // #nosec G101 -- test fixtures
		"secrets/oidc-client-secret": "client-secret-for-test\n", "secrets/openbao-admin-token": "admin-token\n",
		"certs/openbao-ca.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", "secrets/postgres-admin-password": "pg-admin-password\n",
		"certs/postgres-ca.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
		"secrets/s3-access-key": "brought-access\n", "secrets/s3-secret-key": "brought-secret\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, "decisions.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil { // #nosec G703 -- a test file in t.TempDir()
		t.Fatal(err)
	}
	d, err := installer.LoadDecisions(p)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// bundled replaces the brought dependencies by the bundled ones and the
// key store by Kubernetes Secrets.
var bundled = []string{
	"key_store:\n  kind: openbao\n  address: https://openbao.example.com:8200\n  ca_file: certs/openbao-ca.pem\n  token_file: secrets/openbao-admin-token\n",
	"key_store:\n  kind: kubernetes-secrets\n",
	"  postgres:\n    host: db.example.com\n    port: 5432\n    database: fair\n    admin_user: fair_admin\n    admin_password_file: secrets/postgres-admin-password\n    ca_file: certs/postgres-ca.pem\n",
	"  postgres:\n    bundled: true\n",
	"  object_store:\n    endpoint: https://s3.example.com\n    region: us-east-1\n", "  object_store:\n    bundled: true\n",
	"    access_key_file: secrets/s3-access-key\n    secret_key_file: secrets/s3-secret-key\n", "",
	"  keycloak:\n    bundled: false\n", "  keycloak:\n    bundled: true\n",
	"  platform: fair.example.com\n", "  platform: fair.example.com\n  keycloak: id.example.com\n",
}

func newEnv(t *testing.T, d *installer.Decisions) (*Env, *fakeCluster, *fakeBao, *fakeStores, *fakeJS, *fakeHelm, *fakeConn) {
	t.Helper()
	objs, err := preflight.RenderChart(chartDir(t), installer.ChartValues(d), false)
	if err != nil {
		t.Fatal(err)
	}
	c := newFakeCluster(t)
	bao := &fakeBao{}
	st := &fakeStores{buckets: map[string]bool{}, users: map[string]string{}, owners: map[string]string{}}
	js := &fakeJS{streams: map[string]int{}}
	h := &fakeHelm{}
	conn := &fakeConn{}
	e := &Env{Decisions: d, Cluster: c, Release: objs, Stores: st, Helm: h, ChartPath: chartDir(t), Values: installer.ChartValues(d),
		Poll: time.Millisecond, Timeout: 5 * time.Second, Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
		NATS: func(_ context.Context, url string, ca, creds []byte, _ string) (JetStream, func(), error) {
			if len(ca) == 0 || !bytes.Contains(creds, []byte("NATS USER JWT")) || !strings.HasPrefix(url, "tls://") {
				return nil, nil, errors.New("fake NATS: no TLS or credentials")
			}
			return js, func() {}, nil
		},
		DB: func(_ context.Context, addr, user, password, database string, ca []byte, _ string) (dbbootstrap.Conn, func(), error) {
			if addr == "" || user == "" || password == "" || database == "" || len(ca) == 0 {
				return nil, nil, errors.New("fake DB: incomplete connection")
			}
			return conn, func() {}, nil
		},
		ReleaseManifest: map[string][]byte{"release-manifest.json": []byte("{}"), "release-manifest.json.sig": []byte("sig"), "release-signing.pub": []byte("pub")},
	}
	if d.KeyStore.Kind == "openbao" {
		e.KV, e.OpenBao = credentials.NewMemoryStore(), bao
	}
	return e, c, bao, st, js, h, conn
}

// --- tests -----------------------------------------------------------------

// F-014 T-18b (AC-08, AC-11; design §3.4 steps 4 to 7, §3.3, §3.6): a
// bundled install with Kubernetes Secrets over fakes: the namespaces first,
// the CloudNativePG CRDs and residue (webhooks with the CA, after the
// operator, before the Cluster), the bundled objects, the Keycloak key
// store from its Job, every credential, the roles over the superuser's
// forwarded connection, the buckets with their own accounts, the streams,
// the chart, then the release manifest; a second run changes nothing.
func TestProvisionBundled(t *testing.T) {
	ctx := context.Background()
	d := decisions(t, bundled...)
	e, c, _, st, js, h, conn := newEnv(t, d)

	sum, err := e.Credentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Groups) == 0 {
		t.Fatal("no credentials")
	}
	if !strings.HasPrefix(c.applied[0], "Namespace//") {
		t.Errorf("the namespaces are not first: %v", c.applied[:3])
	}
	idx := func(k string) int { return slices.Index(c.applied, k) }
	for _, k := range []string{"CustomResourceDefinition//clusters.postgresql.cnpg.io", "ClusterRole//fair-cnpg-manager-read",
		"Deployment/fair-data/cnpg-controller-manager", "MutatingWebhookConfiguration//fair-cnpg-mutating-webhook-configuration",
		"Cluster/fair-data/fair-db", "Deployment/fair-objects/versitygw", "StatefulSet/fair-platform/nats", "Job/fair-identity/keycloak-keystore"} {
		if idx(k) < 0 {
			t.Errorf("%s not applied", k)
		}
	}
	if order := []int{idx("CustomResourceDefinition//clusters.postgresql.cnpg.io"), idx("Deployment/fair-data/cnpg-controller-manager"),
		idx("MutatingWebhookConfiguration//fair-cnpg-mutating-webhook-configuration"), idx("Cluster/fair-data/fair-db")}; !slices.IsSorted(order) {
		t.Errorf("order: %v", c.applied)
	}
	wh := c.objs["ValidatingWebhookConfiguration//fair-cnpg-validating-webhook-configuration"]
	for _, w := range wh["webhooks"].([]any) {
		if str(w, "clientConfig", "caBundle") == "" {
			t.Errorf("webhook %s without the CA", str(w, "name"))
		}
	}
	for k := range c.objs {
		if strings.HasPrefix(k, "Deployment/fair-platform/") && !strings.HasSuffix(k, "/nats") {
			t.Errorf("a platform workload applied before the chart: %s", k)
		}
	}
	ks, ok, _ := c.GetSecret(ctx, credentials.NSIdentity, keystoreSecret)
	if !ok || ks.Data[keystoreFile][0] != 0x30 || len(ks.Data["keystore-password"]) == 0 {
		t.Fatal("keycloak-tls not created from the Job's key store")
	}
	if !slices.Contains(c.deleted, "Job/fair-identity/keycloak-keystore") || !slices.Contains(c.deleted, "ConfigMap/fair-identity/keycloak-keystore-tool") {
		t.Error("the key store Job is left behind")
	}
	job := find(KeystoreObjects("img"), "Job", credentials.NSIdentity, keystoreJob)
	spec := dig(job, "spec", "template", "spec")
	if dig(spec, "automountServiceAccountToken") != false || dig(spec, "securityContext", "runAsNonRoot") != true ||
		dig(spec, "containers").([]any)[0].(map[string]any)["securityContext"].(map[string]any)["readOnlyRootFilesystem"] != true {
		t.Error("the key store Job is not hardened")
	}

	if err := e.Database(ctx); !errors.Is(err, errFakeCheck) {
		t.Fatalf("database: %v", err)
	}
	if len(conn.sql) != 1 || !strings.Contains(conn.sql[0], "SCRAM-SHA-256$") || !slices.Contains(c.forwards, "fair-data/fair-db-rw:5432") {
		t.Errorf("the roles were not asserted over the forwarded superuser connection: %v", c.forwards)
	}
	pw, _ := credentials.RolePasswords(ctx, credentials.Stores{Secrets: c})
	if strings.Contains(conn.sql[0], pw["app_rw"]) {
		t.Fatal("a password reached the database in clear")
	}

	if err := e.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"fair-audit": true, "fair-reports": false, "fair-audit-worm": true, "fair-backup": false}
	if !maps.Equal(st.buckets, want) {
		t.Errorf("buckets %v", st.buckets)
	}
	for b := range want {
		secret := map[string]string{"fair-audit": "audit-store", "fair-reports": "report-store", "fair-audit-worm": "audit-worm", "fair-backup": "backup-store"}[b]
		acct, _ := e.entry(ctx, credentials.NSPlatform, secret)
		if st.owners[b] != string(acct["access-key"]) || st.users[st.owners[b]] != string(acct["secret-key"]) {
			t.Errorf("%s is not owned by its own account", b)
		}
	}
	root, _ := e.entry(ctx, credentials.NSObjects, "versitygw-root")
	if slices.Contains(slices.Collect(maps.Keys(st.users)), string(root["access-key-id"])) {
		t.Error("the root account was given a bucket")
	}
	if js.streams["FAIR_IAM"] != 1 || js.streams["FAIR_POSTURE"] != 1 {
		t.Errorf("streams %v", js.streams)
	}

	e.HookDecisions = preflight.InstallDecisionsOf(d, []preflight.Override{{Check: "network_plugin", Subject: "cluster/network-plugin", Reason: "kind"}})
	if err := e.Chart(ctx); err != nil {
		t.Fatal(err)
	}
	if h.runs != 1 || c.cms["fair-platform/fair-release-manifest"]["release-manifest.json"] != "{}" {
		t.Error("chart or release manifest")
	}
	// F-014 T-18d: the hook's install decisions, written before the chart.
	if hd, err := preflight.ParseInstallDecisions([]byte(c.cms["fair-platform/fair-install-decisions"]["decisions.json"])); err != nil ||
		len(hd.Overrides) != 1 || hd.Mode != d.Mode {
		t.Errorf("fair-install-decisions: %+v %v", hd, err)
	}
	e.HookDecisions = preflight.InstallDecisionsOf(d, []preflight.Override{{Check: "x", Subject: "y", Reason: "-----BEGIN PRIVATE KEY-----"}})
	if err := e.Chart(ctx); !errors.Is(err, preflight.ErrSecretLooking) || h.runs != 1 {
		t.Errorf("a secret-looking override reached the hook's ConfigMap or the chart: %v (%d runs)", err, h.runs)
	}
	e.HookDecisions = nil

	// A second run: nothing generated again, the same accounts and buckets.
	secretsBefore := c.secrets.SecretList()
	if _, err := e.Credentials(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if after := c.secrets.SecretList(); len(after) != len(secretsBefore) {
		t.Errorf("a second run created %d Secrets", len(after)-len(secretsBefore))
	}
	for _, s := range c.secrets.SecretList() {
		if s.Name == keystoreSecret {
			continue
		}
		if s.Labels["app.kubernetes.io/managed-by"] != "fairctl" {
			t.Errorf("%s/%s is not fairctl's", s.Namespace, s.Name)
		}
	}
}

// With the brought OpenBao key store: its KV mount, a policy per role
// (credentials.Policy), at auth/kubernetes a JWT method validating the
// projected tokens with the cluster's issuer keys, a role per
// ServiceAccount bound to it and audience openbao; the openbao-ca
// ConfigMap; the platform credentials in OpenBao, not in Secrets; brought
// buckets created only when the decisions allow, else checked.
func TestProvisionOpenBao(t *testing.T) {
	ctx := context.Background()
	d := decisions(t)
	e, c, bao, st, _, _, _ := newEnv(t, d)
	if _, err := e.Credentials(ctx); err != nil {
		t.Fatal(err)
	}
	if bao.writes["sys/mounts/secret"]["type"] != "kv" || bao.writes["sys/auth/kubernetes"]["type"] != "jwt" {
		t.Fatalf("mount or auth: %v", slices.Sorted(maps.Keys(bao.writes)))
	}
	cfg := bao.writes["auth/kubernetes/config"]
	if cfg["bound_issuer"] != "https://kubernetes.default.svc.cluster.local" || !strings.Contains(cfg["jwt_validation_pubkeys"].([]string)[0], "PUBLIC KEY") {
		t.Errorf("JWT config %v", cfg)
	}
	for _, r := range credentials.Roles() {
		if bao.writes["sys/policies/acl/fair-"+r.Name]["policy"] != credentials.Policy(r.Name) {
			t.Errorf("policy %s", r.Name)
		}
		role := bao.writes["auth/kubernetes/role/fair-"+r.Name]
		if role["bound_subject"] != "system:serviceaccount:fair-platform:"+r.ServiceAccount || !slices.Equal(role["bound_audiences"].([]string), []string{"openbao"}) ||
			!slices.Equal(role["token_policies"].([]string), []string{"fair-" + r.Name}) || role["role_type"] != "jwt" {
			t.Errorf("role %s: %v", r.Name, role)
		}
	}
	if !strings.Contains(c.cms["fair-platform/openbao-ca"]["ca.crt"], "CERTIFICATE") {
		t.Error("no openbao-ca ConfigMap")
	}
	kv := e.KV.(*credentials.MemoryStore).KVList()
	for _, s := range credentials.PlatformSecrets() {
		if s == "posture-scanner-tls" && d.Scanner.Access != "grant" {
			continue
		}
		if _, ok := kv[credentials.PlatformPath(s)]; !ok {
			t.Errorf("%s not in OpenBao", s)
		}
		if _, ok, _ := c.GetSecret(ctx, credentials.NSPlatform, s); ok {
			t.Errorf("%s is a Secret", s)
		}
	}
	// A hand-made Kubernetes auth method there gets the roles in its form.
	bao2 := &fakeBao{auth: "kubernetes"}
	e.OpenBao = bao2
	if err := e.configureOpenBao(ctx); err != nil {
		t.Fatal(err)
	}
	if r := bao2.writes["auth/kubernetes/role/fair-iam"]; !slices.Equal(r["bound_service_account_names"].([]string), []string{"iam"}) || r["audience"] != "openbao" {
		t.Errorf("kubernetes role %v", r)
	}
	e.OpenBao = &fakeBao{auth: "userpass"}
	if err := e.configureOpenBao(ctx); err == nil {
		t.Error("an unknown auth method at auth/kubernetes accepted")
	}

	// Brought store, create_buckets off: checked only, refused when absent.
	if err := e.stores(ctx); err == nil {
		t.Error("absent brought buckets accepted")
	}
	d.Dependencies.ObjectStore.CreateBuckets = true
	if err := e.stores(ctx); err != nil || !st.buckets["fair-audit"] || st.buckets["fair-reports"] {
		t.Errorf("brought buckets: %v %v", err, st.buckets)
	}
	if !slices.Contains(st.keys, "s3.example.com:443 brought-access") {
		t.Errorf("brought store keys %v", st.keys)
	}
}

func TestKeystoreJobFailure(t *testing.T) {
	d := decisions(t, bundled...)
	e, c, _, _, _, _, _ := newEnv(t, d)
	c.jobFails = true
	delete(c.files, "keycloak-keystore-x1/out/done")
	if _, err := e.Credentials(context.Background()); err == nil || !strings.Contains(err.Error(), "BackoffLimitExceeded") {
		t.Fatalf("a failed key store Job: %v", err)
	}
}

func TestJWKSToPEM(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ec.PublicKey.Bytes()
	x, y := pub[1:33], pub[33:]
	good, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(x),
		"y": base64.RawURLEncoding.EncodeToString(y)}, map[string]any{"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"}}})
	p, err := JWKSToPEM(good)
	if err != nil || len(p) != 1 || !strings.Contains(p[0], "PUBLIC KEY") {
		t.Fatalf("%v %v", p, err)
	}
	for name, bad := range map[string]string{
		"empty":     `{"keys":[]}`,
		"short rsa": `{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`,
		"off curve": `{"keys":[{"kty":"EC","crv":"P-256","x":"AQAB","y":"AQAB"}]}`,
		"oct":       `{"keys":[{"kty":"oct","k":"AQAB"}]}`,
	} {
		if _, err := JWKSToPEM([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The embedded residue is deploy/bundled's.
func TestResidueIsTheBundledOne(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "deploy/bundled/postgres/cluster/cluster-scoped.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), bytes.ReplaceAll(residue, []byte("\r\n"), []byte("\n"))) {
		t.Fatal("internal/provision/residue differs from deploy/bundled/postgres/cluster/cluster-scoped.yaml")
	}
}

// The network probe runs the release's fairctl image with its entry points.
func TestNetworkProbeOptions(t *testing.T) {
	d := decisions(t)
	e, c, _, _, _, _, _ := newEnv(t, d)
	o, err := NetworkProbe(c, e.Release, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.Image, "/fair-fairctl@sha256:") || o.Serve[0] != "/fairctl" || o.Connect("10.0.0.1:8443")[2] != "connect" {
		t.Fatalf("%+v", o)
	}
	res, err := preflight.RunNetworkProbe(context.Background(), preflight.ProbeOptions{Cluster: probeCluster{c}, Image: o.Image, Serve: o.Serve, Connect: o.Connect,
		Poll: time.Millisecond, Timeout: time.Second}, preflight.ModeSelfHosted)
	if err != nil || len(res.Leftovers) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
}

// probeCluster plays an enforcing plugin: a client succeeds only once the
// allow policy exists.
type probeCluster struct{ *fakeCluster }

func (p probeCluster) Pod(_ context.Context, _, name string) (preflight.PodState, error) {
	switch {
	case strings.Contains(name, "server"):
		return preflight.PodState{Phase: "Running", IP: "10.1.2.3"}, nil
	case strings.Contains(name, "allow"):
		return preflight.PodState{Phase: "Succeeded"}, nil
	}
	return preflight.PodState{Phase: "Failed"}, nil
}
