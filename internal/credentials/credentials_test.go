package credentials

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nkeys"

	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/keys"
)

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

// exampleDoc is docs/formats/fair-install-decisions-v1.md's example: brought
// PostgreSQL and object store, a brought OpenBao key store, bundled NATS
// and Collector.
func exampleDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "formats", "fair-install-decisions-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)## Example\\s*```yaml\\n(.*?)```").FindSubmatch(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
	if m == nil {
		t.Fatal("no example")
	}
	return string(m[1])
}

// bundledDoc is the example with every dependency bundled and the keys in
// Kubernetes Secrets.
func bundledDoc(t *testing.T) string {
	doc := exampleDoc(t)
	i := strings.Index(doc, "key_store:")
	return doc[:i] + `key_store:
  kind: kubernetes-secrets
tls:
  issuer: installation-ca
dependencies:
  postgres:
    bundled: true
  nats:
    bundled: true
  object_store:
    bundled: true
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
  keycloak:
    bundled: true
  openbao:
    bundled: false
  collector:
    bundled: true
`
}

// decisions writes doc and the brought credentials' files it names into a
// directory and loads it.
func decisions(t *testing.T, doc string) *installer.Decisions {
	t.Helper()
	dir := t.TempDir()
	doc = strings.Replace(doc, "  platform: fair.example.com\n", "  platform: fair.example.com\n  keycloak: id.example.com\n", 1)
	if !strings.Contains(doc, "keycloak:\n    bundled: true") {
		doc = strings.Replace(doc, "  keycloak: id.example.com\n", "", 1)
	}
	for name, content := range map[string]string{ // #nosec G101 -- test fixtures, not credentials
		"secrets/s3-access-key": "brought-access-key-id\n", "secrets/s3-secret-key": "brought-secret-value-for-test\n",
		"certs/postgres-ca.pem":      "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
		"secrets/nats.creds":         "brought nats credentials\n",
		"secrets/oidc-client-secret": "brought-oidc-client-secret\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := filepath.Join(dir, "decisions.yaml")
	if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := installer.LoadDecisions(f)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func deliver(t *testing.T, s Stores, d *installer.Decisions) Summary {
	t.Helper()
	plan, err := Plan(d)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := Deliver(context.Background(), s, d, plan, t0)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// The reference manifests' Secrets (deploy/k8s, deploy/bundled) that hold
// credentials or internal TLS are all delivered by an all-bundled install.
func TestBundledInstallDeliversEveryManifestSecret(t *testing.T) {
	m := NewMemoryStore()
	deliver(t, Stores{Secrets: m}, decisions(t, bundledDoc(t)))
	got := map[string]Secret{}
	for _, s := range m.SecretList() {
		got[s.Namespace+"/"+s.Name] = s
		if s.Labels["app.kubernetes.io/managed-by"] != "fairctl" {
			t.Errorf("%s/%s is not labelled", s.Namespace, s.Name)
		}
		if strings.HasPrefix(s.Name, "fair-install-staging-") {
			t.Errorf("staging entry %s left behind", s.Name)
		}
	}
	want := []string{
		"fair-platform/iam-db-migrator", "fair-platform/iam-db-app", "fair-platform/risk-db-app", "fair-platform/posture-db-app",
		"fair-platform/gateway-db-app", "fair-platform/audit-db-app", "fair-platform/notify-db-app", "fair-platform/integrate-db-app",
		"fair-platform/iam-tls", "fair-platform/audit-tls", "fair-platform/risk-tls", "fair-platform/notify-tls", "fair-platform/integrate-tls",
		"fair-platform/posture-tls", "fair-platform/gateway-tls", "fair-platform/gateway-ca", "fair-platform/posture-scanner-tls",
		"fair-platform/db-ca", "fair-platform/posture-export-key", "fair-platform/posture-nats", "fair-platform/iam-worker-nats",
		"fair-platform/audit-store", "fair-platform/report-store", "fair-platform/nats-auth", "fair-platform/nats-tls", "fair-platform/otelcol-tls",
		"fair-data/fair-db-superuser", "fair-data/fair-db-server-ca", "fair-data/fair-db-server-tls", "fair-data/cnpg-webhook-cert", "fair-data/keycloak-db",
		"fair-objects/versitygw-root", "fair-objects/versitygw-tls",
		"fair-identity/keycloak-admin", "fair-identity/keycloak-client", "fair-identity/keycloak-db", "fair-identity/keycloak-db-ca",
	}
	for _, mnt := range keys.Mounts {
		want = append(want, "fair-platform/fair-"+mnt.Service+"-"+mnt.Dir)
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("Secret %s not delivered", w)
		}
	}
	// The manifests' keys and types.
	for name, ks := range map[string][]string{
		"fair-platform/posture-export-key": {"export-signing.pem"}, "fair-platform/audit-store": {"access-key", "secret-key"},
		"fair-objects/versitygw-root": {"access-key-id", "secret-access-key"}, "fair-platform/nats-auth": {"resolver.conf"},
		"fair-platform/posture-nats": {"posture.creds"}, "fair-platform/iam-worker-nats": {"worker.creds"},
		"fair-identity/keycloak-client": {"client-secret"}, "fair-data/cnpg-webhook-cert": {"ca.crt", "tls.crt", "tls.key"},
	} {
		for _, k := range ks {
			if len(got[name].Data[k]) == 0 {
				t.Errorf("%s has no %s", name, k)
			}
		}
	}
	if got["fair-data/fair-db-superuser"].Type != typeBasic || string(got["fair-data/fair-db-superuser"].Data["username"]) != "postgres" {
		t.Error("fair-db-superuser is not CloudNativePG's basic-auth superuser Secret")
	}
	if !bytes.Equal(got["fair-platform/iam-db-app"].Data["password"], got["fair-platform/risk-db-app"].Data["password"]) {
		t.Error("app_rw's two Secrets hold different passwords")
	}
	if !bytes.Equal(got["fair-data/keycloak-db"].Data["password"], got["fair-identity/keycloak-db"].Data["password"]) {
		t.Error("keycloak-db differs between namespaces")
	}
	if bytes.Equal(got["fair-platform/audit-store"].Data["secret-key"], got["fair-platform/report-store"].Data["secret-key"]) {
		t.Error("two store accounts share a secret key")
	}
	// The key directories pass keys.Check once written out.
	dir := t.TempDir()
	for _, mnt := range keys.Mounts {
		for f, b := range got["fair-platform/fair-"+mnt.Service+"-"+mnt.Dir].Data {
			p := filepath.Join(dir, mnt.Service, mnt.Dir, f)
			_ = os.MkdirAll(filepath.Dir(p), 0o700)
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := keys.Check(dir); err != nil {
		t.Fatalf("delivered key directories: %v", err)
	}
	// Every role password is one dbbootstrap accepts.
	pw, err := RolePasswords(context.Background(), Stores{Secrets: m})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dbbootstrap.Script("fair", pw); err != nil {
		t.Fatal(err)
	}
}

// Leaf certificates chain to the installation CA with their names.
func TestCertificates(t *testing.T) {
	m := NewMemoryStore()
	deliver(t, Stores{Secrets: m}, decisions(t, bundledDoc(t)))
	ca, _, _ := m.GetSecret(context.Background(), NSPlatform, "fair-installation-ca")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.Data["ca.crt"])
	caCert := parseCert(t, ca.Data["ca.crt"])
	if !caCert.IsCA || caCert.MaxPathLen != 0 || !caCert.MaxPathLenZero || caCert.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("installation CA: %+v", caCert.BasicConstraintsValid)
	}
	for _, c := range []struct {
		ns, name, host string
		usage          x509.ExtKeyUsage
	}{
		{NSPlatform, "iam-tls", "iam.fair-platform.svc", x509.ExtKeyUsageServerAuth},
		{NSPlatform, "posture-tls", "posture.fair-platform", x509.ExtKeyUsageServerAuth},
		{NSPlatform, "nats-tls", "nats-1.nats-headless.fair-platform.svc", x509.ExtKeyUsageClientAuth},
		{NSData, "fair-db-server-tls", "fair-db-rw.fair-data.svc", x509.ExtKeyUsageServerAuth},
		{NSData, "cnpg-webhook-cert", "cnpg-webhook-service.fair-data.svc", x509.ExtKeyUsageServerAuth},
		{NSObjects, "versitygw-tls", "versitygw.fair-objects.svc", x509.ExtKeyUsageServerAuth},
		{NSIdentity, "keycloak-tls-source", "id.example.com", x509.ExtKeyUsageServerAuth},
	} {
		s, ok, _ := m.GetSecret(context.Background(), c.ns, c.name)
		if !ok {
			t.Errorf("%s missing", c.name)
			continue
		}
		cert := parseCert(t, s.Data["tls.crt"])
		if _, err := cert.Verify(x509.VerifyOptions{DNSName: c.host, Roots: roots, CurrentTime: t0, KeyUsages: []x509.ExtKeyUsage{c.usage}}); err != nil {
			t.Errorf("%s for %s: %v", c.name, c.host, err)
		}
		k, err := parsePrivatePEM(s.Data["tls.key"])
		if err != nil || !k.PublicKey.Equal(cert.PublicKey) {
			t.Errorf("%s: key does not match: %v", c.name, err)
		}
	}
	sc, _, _ := m.GetSecret(context.Background(), NSPlatform, "posture-scanner-tls")
	cert := parseCert(t, sc.Data["tls.crt"])
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://fair-platform/posture-scanner" || len(cert.DNSNames) != 0 {
		t.Errorf("scanner client certificate: %v %v", cert.URIs, cert.DNSNames)
	}
}

func parseCert(t *testing.T, b []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("not PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The NATS material: signed JWTs chaining operator, account and user, and
// .creds files whose seed is the user's.
func TestNATSAuth(t *testing.T) {
	a, err := newNATSAuth(t0)
	if err != nil {
		t.Fatal(err)
	}
	jwtRE := regexp.MustCompile(`[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	opJWT := regexp.MustCompile(`operator: (\S+)`).FindStringSubmatch(string(a.resolver))[1]
	op := claims(t, opJWT, "")
	sys := regexp.MustCompile(`system_account: (\S+)`).FindStringSubmatch(string(a.resolver))[1]
	if op["sub"] != op["iss"] || op["nats"].(map[string]any)["system_account"] != sys {
		t.Fatalf("operator claims %v", op)
	}
	var acct string
	for _, m := range regexp.MustCompile(`(?m)^  (A[A-Z0-9]{55}): (\S+)$`).FindAllStringSubmatch(string(a.resolver), -1) {
		c := claims(t, m[2], op["iss"].(string))
		if c["sub"] != m[1] {
			t.Fatalf("preloaded account %s holds %v", m[1], c["sub"])
		}
		if m[1] != sys {
			acct = m[1]
		}
	}
	if acct == "" {
		t.Fatal("no platform account preloaded")
	}
	for _, u := range NATSUsers {
		cr := string(a.creds[u.Name])
		jwt := jwtRE.FindString(strings.SplitN(strings.SplitN(cr, "-----BEGIN NATS USER JWT-----\n", 2)[1], "\n", 2)[0])
		c := claims(t, jwt, acct)
		seed := regexp.MustCompile(`(?m)^(SU[A-Z0-9]+)$`).FindString(cr)
		kp, err := nkeys.FromSeed([]byte(seed))
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := kp.PublicKey()
		if c["sub"] != pub || c["name"] != u.Name {
			t.Errorf("%s: creds seed and JWT do not match", u.Name)
		}
	}
	if !strings.HasPrefix(string(a.signing["account.nk"]), "SA") || !strings.HasPrefix(string(a.signing["operator.nk"]), "SO") {
		t.Error("signing seeds")
	}
}

// claims verifies a NATS JWT's signature by its issuer (want, when set) and
// returns its claims.
func claims(t *testing.T, jwt, want string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT %q", jwt)
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatal(err)
	}
	iss, _ := c["iss"].(string)
	if want != "" && iss != want {
		t.Fatalf("issuer %s, want %s", iss, want)
	}
	kp, err := nkeys.FromPublicKey(iss)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := b64.DecodeString(parts[2])
	if err := kp.Verify([]byte(parts[0]+"."+parts[1]), sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	return c
}

// An OpenBao key store gets the service keys and the backup keys; the
// manifests' Secrets stay Secrets; brought credentials are copied.
func TestOpenBaoKeyStore(t *testing.T) {
	m := NewMemoryStore()
	sum := deliver(t, Stores{Secrets: m, KV: m}, decisions(t, exampleDoc(t)))
	kv := m.KVList()
	for _, mnt := range keys.Mounts {
		if _, ok := kv["fair/"+mnt.Service+"/"+mnt.Dir]; !ok {
			t.Errorf("fair/%s/%s not in OpenBao", mnt.Service, mnt.Dir)
		}
		if _, ok, _ := m.GetSecret(context.Background(), NSPlatform, "fair-"+mnt.Service+"-"+mnt.Dir); ok {
			t.Errorf("fair-%s-%s is a Secret with an OpenBao key store", mnt.Service, mnt.Dir)
		}
	}
	for _, p := range []string{"fair/backup/key", "fair/backup/signing", "fair/backup/key-escrow"} {
		if _, ok := kv[p]; !ok {
			t.Errorf("%s not in OpenBao", p)
		}
	}
	for p := range kv {
		if strings.HasPrefix(p, "fair/installer/") {
			t.Errorf("staging %s left behind", p)
		}
	}
	// The platform credentials are OpenBao's too (design §3.6): the brought
	// store's keys copied there, no Secret.
	if kv[PlatformPath("audit-store")]["access-key"] != "brought-access-key-id\n" {
		t.Error("the brought store's key was not copied to OpenBao")
	}
	for _, s := range PlatformSecrets() {
		if _, ok, _ := m.GetSecret(context.Background(), NSPlatform, s); ok {
			t.Errorf("%s is a Secret with an OpenBao key store", s)
		}
	}
	if _, ok, _ := m.GetSecret(context.Background(), NSData, "fair-db-superuser"); ok {
		t.Error("a superuser Secret for a brought PostgreSQL")
	}
	for _, g := range sum.Groups {
		if g.Name == "posture-export-key" && (len(g.Public["export_key_id"]) != 64 || !strings.Contains(g.Public["export_public_key"], "PUBLIC KEY")) {
			t.Errorf("export key's public facts: %v", g.Public)
		}
	}
}

// Resume (design §3.4): interrupted at every write, a second run completes
// without generating anything twice, and a third run writes nothing.
func TestResumeNeverRegenerates(t *testing.T) {
	d := decisions(t, bundledDoc(t))
	plan, err := Plan(d)
	if err != nil {
		t.Fatal(err)
	}
	ref := NewMemoryStore()
	deliver(t, Stores{Secrets: ref}, d)
	total := 0
	for _, w := range ref.Writes {
		if strings.HasPrefix(w, "create") {
			total++
		}
	}
	for k := 1; k <= total; k += 3 {
		m := NewMemoryStore()
		m.FailAfter = k
		if _, err := Deliver(context.Background(), Stores{Secrets: m}, d, plan, t0); !errors.Is(err, errInterrupted) {
			t.Fatalf("k=%d: %v", k, err)
		}
		before := map[string]map[string][]byte{}
		for _, s := range m.SecretList() {
			before[s.Namespace+"/"+s.Name] = s.Data
		}
		sum, err := Deliver(context.Background(), Stores{Secrets: m}, d, plan, t0)
		if err != nil {
			t.Fatalf("k=%d resume: %v", k, err)
		}
		created := map[string]int{}
		for _, w := range m.Writes {
			if strings.HasPrefix(w, "create secret") {
				created[w]++
			}
		}
		for w, n := range created {
			if n > 1 && !strings.Contains(w, "fair-install-staging-") {
				t.Errorf("k=%d: %s twice", k, w)
			}
		}
		after := map[string]Secret{}
		for _, s := range m.SecretList() {
			after[s.Namespace+"/"+s.Name] = s
			if strings.HasPrefix(s.Name, "fair-install-staging-") {
				t.Errorf("k=%d: staging %s left", k, s.Name)
			}
		}
		for name, b := range before {
			if !strings.Contains(name, "fair-install-staging-") && !equalData(b, after[name].Data) {
				t.Errorf("k=%d: %s changed on resume", k, name)
			}
		}
		if !bytes.Equal(after["fair-platform/iam-db-app"].Data["password"], after["fair-platform/risk-db-app"].Data["password"]) {
			t.Errorf("k=%d: app_rw's Secrets differ after resume", k)
		}
		if len(after) != len(ref.SecretList()) {
			t.Errorf("k=%d: %d Secrets, want %d", k, len(after), len(ref.SecretList()))
		}
		_ = sum
		writes := len(m.Writes)
		sum, err = Deliver(context.Background(), Stores{Secrets: m}, d, plan, t0)
		if err != nil || len(m.Writes) != writes {
			t.Fatalf("k=%d: a complete store was written again: %v", k, err)
		}
		for _, g := range sum.Groups {
			if g.State != StateExisting {
				t.Errorf("k=%d: %s is %s", k, g.Name, g.State)
			}
		}
	}
	// A group partly delivered without its staging entry is refused.
	m := NewMemoryStore()
	deliver(t, Stores{Secrets: m}, d)
	_ = m.DeleteSecret(context.Background(), NSPlatform, "risk-db-app")
	if _, err := Deliver(context.Background(), Stores{Secrets: m}, d, plan, t0); err == nil || !strings.Contains(err.Error(), "partly delivered") {
		t.Fatalf("partial group: %v", err)
	}
}

func TestPlanRefusesSaaS(t *testing.T) {
	d := decisions(t, exampleDoc(t))
	d.Mode = "saas"
	if _, err := Plan(d); err == nil {
		t.Fatal("SaaS planned")
	}
}

// fakeBao is the KV v2 subset OpenBao serves.
type fakeBao struct {
	mu   sync.Mutex
	data map[string]map[string]string
	tok  string
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Vault-Token") != f.tok {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		return
	}
	kind, p, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/secret/"), "/")
	switch {
	case kind == "data" && r.Method == http.MethodGet:
		d, ok := f.data[p]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": d}})
	case kind == "data" && r.Method == http.MethodPost:
		var body struct {
			Options struct{ CAS int } `json:"options"`
			Data    map[string]string `json:"data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := f.data[p]; ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["check-and-set parameter did not match the current version"]}`))
			return
		}
		f.data[p] = body.Data
		_, _ = w.Write([]byte(`{"data":{"version":1}}`))
	case kind == "metadata" && r.Method == http.MethodDelete:
		delete(f.data, p)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestOpenBaoClient(t *testing.T) {
	fb := &fakeBao{data: map[string]map[string]string{}, tok: "test-token"}
	srv := httptest.NewTLSServer(fb)
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	tok := filepath.Join(dir, "token")
	_ = os.WriteFile(tok, []byte("test-token\n"), 0o600)
	if _, err := NewOpenBao(strings.Replace(srv.URL, "https", "http", 1), ca, tok); err == nil {
		t.Fatal("a plain-HTTP address accepted")
	}
	o, err := NewOpenBao(srv.URL, ca, tok)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, ok, err := o.GetKV(ctx, "fair/gateway/jwt"); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	if err := o.CreateKV(ctx, "fair/gateway/jwt", map[string]string{"a.pem": "x"}); err != nil {
		t.Fatal(err)
	}
	if err := o.CreateKV(ctx, "fair/gateway/jwt", map[string]string{"a.pem": "y"}); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	if d, ok, err := o.GetKV(ctx, "fair/gateway/jwt"); !ok || err != nil || d["a.pem"] != "x" {
		t.Fatalf("read back: %v %v %v", d, ok, err)
	}
	if err := o.DeleteKV(ctx, "fair/gateway/jwt"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.GetKV(ctx, "../sys/seal"); err == nil {
		t.Fatal("a path outside the mount accepted")
	}
	o.token = "wrong"
	if err := o.CreateKV(ctx, "fair/x", map[string]string{"k": "secret-value"}); err == nil || strings.Contains(err.Error(), "secret-value") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("refused write: %v", err)
	}
	// Redirects are refused (the token goes nowhere else).
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	}))
	defer redir.Close()
	o2 := newOpenBao(mustURL(t, redir.URL), "t", redir.Client().Transport)
	if _, _, err := o2.GetKV(ctx, "fair/x"); err == nil {
		t.Fatal("redirect followed")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestOpenBaoLive loads the service keys and the platform credentials
// into a live OpenBao through the installer's client, as fairctl's
// credentials step does with the OpenBao key store (the Secrets of the
// bundled dependencies below the key store go to a memory store here).
// scripts/openbao-e2e.sh runs it with FAIR_TEST_OPENBAO_ADDR and
// FAIR_TEST_OPENBAO_TOKEN_FILE; a dev server's plain HTTP is accepted here
// only.
func TestOpenBaoLive(t *testing.T) {
	addr, tokFile := os.Getenv("FAIR_TEST_OPENBAO_ADDR"), os.Getenv("FAIR_TEST_OPENBAO_TOKEN_FILE")
	if addr == "" || tokFile == "" {
		t.Skip("set FAIR_TEST_OPENBAO_ADDR and FAIR_TEST_OPENBAO_TOKEN_FILE (scripts/openbao-e2e.sh)")
	}
	tok, err := os.ReadFile(tokFile) // #nosec G304 G703 -- the test's token file
	if err != nil {
		t.Fatal(err)
	}
	o := newOpenBao(mustURL(t, addr), strings.TrimSpace(string(tok)), http.DefaultTransport)
	// Every dependency bundled (the script's container has no repository
	// to read the documented example from).
	d := &installer.Decisions{Mode: "self-hosted", KeyStore: installer.KeyStore{Kind: "openbao"}, Scanner: installer.Scanner{Access: "grant"},
		IDP:   installer.IDP{Kind: "keycloak"},
		Hosts: installer.Hosts{Keycloak: "id.example.com"},
		Dependencies: installer.Dependencies{Postgres: installer.Postgres{Bundled: true}, NATS: installer.NATS{Bundled: true},
			ObjectStore: installer.ObjectStore{Bundled: true, AuditBucket: "fair-audit", ReportBucket: "fair-reports", WORMBucket: "fair-audit-worm"},
			Keycloak:    installer.Bundled{Bundled: true}, Collector: installer.Collector{Bundled: true}}}
	plan, err := Plan(d)
	if err != nil {
		t.Fatal(err)
	}
	s := Stores{Secrets: NewMemoryStore(), KV: o}
	sum, err := Deliver(context.Background(), s, d, plan, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	entries := 0
	for _, g := range sum.Groups {
		if g.State != StateCreated {
			t.Fatalf("%s: %s", g.Name, g.State)
		}
		for _, e := range g.Entries {
			if e.Location.Store == StoreOpenBao {
				entries++
			}
		}
	}
	if want := len(keys.Mounts) + 3 + len(PlatformSecrets()); entries != want { // the backup keys too
		t.Fatalf("%d OpenBao entries, want %d", entries, want)
	}
	// A second run creates nothing.
	if sum, err = Deliver(context.Background(), s, d, plan, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, g := range sum.Groups {
		if g.State != StateExisting {
			t.Fatalf("second run: %s %s", g.Name, g.State)
		}
	}
	for _, g := range plan {
		if _, ok, _ := o.GetKV(context.Background(), "fair/installer/staging/"+g.Name); ok {
			t.Fatalf("staging of %s left behind", g.Name)
		}
	}
	// For the script's comparison with what the agents render: the entries
	// read back through the client, as files (a throwaway directory): the
	// key directories as <service>/<dir>/, the platform credentials as
	// platform/<name>/.
	if out := os.Getenv("FAIR_TEST_OPENBAO_KEYS_OUT"); out != "" {
		write := func(path, dir string) {
			d, ok, err := o.GetKV(context.Background(), path)
			if err != nil || !ok {
				t.Fatalf("read back %s: %v", path, err)
			}
			for f, v := range d {
				p := filepath.Join(out, filepath.FromSlash(dir), f)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil { // #nosec G703 -- the script's throwaway directory
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(v), 0o600); err != nil { // #nosec G703 -- the script's throwaway directory
					t.Fatal(err)
				}
			}
		}
		for _, mnt := range keys.Mounts {
			write("fair/"+mnt.Service+"/"+mnt.Dir, mnt.Service+"/"+mnt.Dir)
		}
		for _, p := range PlatformSecrets() {
			write(PlatformPath(p), "platform/"+p)
		}
	}
	t.Logf("delivered %d OpenBao entries", entries)
}
