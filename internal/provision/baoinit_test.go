package provision

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
)

// fakeBaoCluster plays three bundled OpenBao servers sharing one raft
// store: initialized once, each sealed until it receives the threshold of
// shares (a follower only after the leader is unsealed).
type fakeBaoCluster struct {
	mu        sync.Mutex
	init      *BaoInit
	shares    []string
	root      string
	unsealed  map[string]bool
	progress  map[string][]string
	generated []string // root tokens generated from shares
	kms       bool
}

func (f *fakeBaoCluster) server(addr string) BaoServer {
	pod := "service"
	if strings.HasSuffix(addr, ":40001") {
		pod = "pod"
	}
	return &fakeBaoServer{f: f, pod: pod}
}

type fakeBaoServer struct {
	f   *fakeBaoCluster
	pod string
}

func (s *fakeBaoServer) SealStatus(context.Context) (BaoSealStatus, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	n := s.f.cur()
	st := BaoSealStatus{Type: "shamir", Initialized: s.f.init != nil, Sealed: !s.f.unsealed[n], Progress: len(s.f.progress[n])}
	if s.f.kms && s.f.init != nil {
		st.Sealed = false
	}
	return st, nil
}

// cur is the pod a forward reaches: the fake cluster's last ForwardPod.
var currentPod string

func (f *fakeBaoCluster) cur() string { return currentPod }

func (s *fakeBaoServer) Init(_ context.Context, req BaoInit) ([]string, string, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.f.init != nil {
		return nil, "", errors.New("already initialized")
	}
	n := req.SecretShares
	if req.RecoveryShares > 0 {
		n = req.RecoveryShares
	}
	for range n {
		b := make([]byte, 33)
		_, _ = rand.Read(b)
		s.f.shares = append(s.f.shares, base64.StdEncoding.EncodeToString(b))
	}
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	s.f.init, s.f.root = &req, "s."+base64.RawURLEncoding.EncodeToString(b)
	return slices.Clone(s.f.shares), s.f.root, nil
}

func (s *fakeBaoServer) Unseal(_ context.Context, share string) (BaoSealStatus, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	n := s.f.cur()
	if !slices.Contains(s.f.shares, share) {
		return BaoSealStatus{}, errors.New("invalid key")
	}
	if n != "openbao-0" && !s.f.unsealed["openbao-0"] {
		return BaoSealStatus{}, errors.New("no leader to join")
	}
	s.f.progress[n] = append(s.f.progress[n], share)
	t := s.f.init.SecretThreshold
	if len(s.f.progress[n]) >= t {
		s.f.unsealed[n] = true
	}
	return BaoSealStatus{Initialized: true, Sealed: !s.f.unsealed[n], Progress: len(s.f.progress[n]) % t}, nil
}

func (s *fakeBaoServer) GenerateRoot(_ context.Context, shares []string) (string, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	t := s.f.init.SecretThreshold
	if s.f.init.RecoveryShares > 0 {
		t = s.f.init.RecoveryThreshold
	}
	if len(shares) < t {
		return "", errors.New("too few shares")
	}
	for _, sh := range shares {
		if !slices.Contains(s.f.shares, sh) {
			return "", errors.New("invalid key")
		}
	}
	tok := fmt.Sprintf("s.generated%d", len(s.f.generated))
	s.f.generated = append(s.f.generated, tok)
	return tok, nil
}

// podCluster records which pod a ForwardPod reaches for the fake servers.
type podCluster struct{ *fakeCluster }

func (p podCluster) ForwardPod(ctx context.Context, ns, pod string, port int) (string, func(), error) {
	currentPod = pod
	return p.fakeCluster.ForwardPod(ctx, ns, pod, port)
}

func (p podCluster) Pods(ctx context.Context, ns, selector string) ([]string, error) {
	if ns == credentials.NSOpenBao && selector == baoSelector {
		return []string{"openbao-2", "openbao-0", "openbao-1"}, nil
	}
	return p.fakeCluster.Pods(ctx, ns, selector)
}

// bundledBaoDecisions are the bundled example with the bundled OpenBao as
// the key store, its shares written to custodian files in dir.
// Paths in it are relative to the decisions file; its directory
// custodians/ is created mode 0700.
func bundledBaoDecisions(t *testing.T, unseal string) (*installer.Decisions, string) {
	t.Helper()
	r := slices.Clone(bundled)
	r[1] = "key_store:\n  kind: openbao\n"
	r = append(r, "  openbao:\n    bundled: false\n", "  openbao:\n    bundled: true\n    unseal:\n"+unseal)
	d := decisions(t, r...)
	dir := d.Path("custodians")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return d, dir
}

const shamirUnseal = "      shamir:\n        shares: 3\n        threshold: 2\n        custodians: [custodians/share-1, custodians/share-2, custodians/share-3]\n"

func newBaoEnv(t *testing.T, d *installer.Decisions, f *fakeBaoCluster) (*Env, *fakeCluster, *fakeBao, *bytes.Buffer) {
	t.Helper()
	e, c, _, _, _, _, _ := newEnv(t, d)
	bao := &fakeBao{}
	var out bytes.Buffer
	e.Cluster = podCluster{c}
	e.KV, e.OpenBao = nil, nil
	e.Out = &installer.Output{Stdout: &out, Stderr: &out}
	mem := credentials.NewMemoryStore()
	e.BaoServers = func(addr string, ca []byte) (BaoServer, error) {
		if !bytes.Contains(ca, []byte("CERTIFICATE")) || !strings.HasPrefix(addr, "https://127.0.0.1:") {
			return nil, errors.New("fake OpenBao: not the bundled store's TLS")
		}
		return f.server(addr), nil
	}
	e.BaoClients = func(_ string, _ []byte, token string) (credentials.KV, OpenBaoAdmin, error) {
		if token != f.root && !slices.Contains(f.generated, token) {
			return nil, nil, errors.New("fake OpenBao: a token it never issued")
		}
		return mem, bao, nil
	}
	return e, c, bao, &out
}

// TestBundledOpenBaoShamir (F-014 T-18c; design §3.6 "Bundled OpenBao
// initialization", D-OQ9): step 4 initializes the bundled OpenBao once,
// writes each share to its custodian file (new, 0600) and nowhere else,
// unseals every server, configures it with the initialization's root
// token and revokes that token at the end; a later run generates a token
// from the custodian files; refusals come before anything is generated.
func TestBundledOpenBaoShamir(t *testing.T) {
	ctx := context.Background()
	d, dir := bundledBaoDecisions(t, shamirUnseal)
	f := &fakeBaoCluster{unsealed: map[string]bool{}, progress: map[string][]string{}}
	e, c, bao, out := newBaoEnv(t, d, f)
	if _, err := e.Credentials(ctx); err != nil {
		t.Fatal(err)
	}
	if f.init == nil || f.init.SecretShares != 3 || f.init.SecretThreshold != 2 {
		t.Fatalf("init %+v", f.init)
	}
	for i, sh := range f.shares {
		p := filepath.Join(dir, fmt.Sprintf("share-%d", i+1))
		b, err := os.ReadFile(p) // #nosec G304 -- the test's custodian file
		if err != nil || strings.TrimSpace(string(b)) != sh {
			t.Errorf("custodian file %d: %v", i+1, err)
		}
		if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("custodian file %d: mode %04o", i+1, fi.Mode().Perm())
		}
	}
	for _, n := range []string{"openbao-0", "openbao-1", "openbao-2"} {
		if !f.unsealed[n] {
			t.Errorf("%s sealed", n)
		}
	}
	if bao.writes["sys/mounts/secret"]["type"] != "kv" || bao.writes["auth/kubernetes/role/fair-iam-migrate"] == nil {
		t.Errorf("OpenBao not configured: %v", slices.Sorted(maps.Keys(bao.writes)))
	}
	if !strings.Contains(c.cms["fair-platform/openbao-ca"]["ca.crt"], "CERTIFICATE") {
		t.Error("no openbao-ca ConfigMap from openbao-tls")
	}
	if _, ok := e.KV.(*credentials.MemoryStore).KVList()[credentials.PlatformPath("iam-db-migrator")]; !ok {
		t.Error("the platform credentials are not in the bundled OpenBao")
	}
	// The bundled objects were applied, the StatefulSet among them.
	if c.objs["StatefulSet/openbao/openbao"] == nil {
		t.Error("the bundled OpenBao was not applied")
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := bao.writes["auth/token/revoke-self"]; !ok {
		t.Error("the root token was not revoked")
	}
	// No share and no token in the output or any Secret or ConfigMap.
	secrets := slices.Concat(f.shares, []string{f.root})
	var stored strings.Builder
	for _, s := range c.secrets.SecretList() {
		for _, v := range s.Data {
			stored.Write(v)
		}
	}
	for _, cm := range c.cms {
		for _, v := range cm {
			stored.WriteString(v)
		}
	}
	for _, s := range secrets {
		if strings.Contains(out.String(), s) || strings.Contains(stored.String(), s) {
			t.Fatal("a share or the root token left the custodian files")
		}
	}

	// A later run (a resumed install): no token in memory; one is
	// generated from the custodian files, used, and revoked.
	e2, _, bao2, _ := newBaoEnv(t, d, f)
	e2.Cluster = podCluster{c}
	if err := e2.BundledOpenBaoReady(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.generated) != 1 || e2.baoToken != f.generated[0] {
		t.Fatalf("generated %v", f.generated)
	}
	if err := e2.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := bao2.writes["auth/token/revoke-self"]; !ok {
		t.Error("the generated token was not revoked")
	}
	if f.init.SecretShares != 3 || len(f.shares) != 3 {
		t.Error("initialized twice")
	}
}

// Custodian paths are refused before anything is generated: an existing
// file, a directory open to group or others, a missing directory.
func TestBundledOpenBaoCustodianRefusals(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(dir string){
		"existing file": func(dir string) { _ = os.WriteFile(filepath.Join(dir, "share-2"), []byte("x"), 0o600) },
		"missing dir":   func(dir string) { _ = os.Remove(dir) },
	}
	if runtime.GOOS != "windows" {
		cases["group-readable dir"] = func(dir string) { _ = os.Chmod(dir, 0o750) } // #nosec G302 -- the refusal under test
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			d, dir := bundledBaoDecisions(t, shamirUnseal)
			spoil(dir)
			f := &fakeBaoCluster{unsealed: map[string]bool{}, progress: map[string][]string{}}
			e, c, _, _ := newBaoEnv(t, d, f)
			if _, err := e.Credentials(ctx); err == nil || !strings.Contains(err.Error(), "custodian") {
				t.Fatalf("accepted: %v", err)
			}
			if len(c.secrets.SecretList()) != 0 || f.init != nil {
				t.Error("something was generated or initialized before the refusal")
			}
		})
	}
}

// A KMS seal: its stanza and credential files become Secrets of namespace
// openbao with an egress rule; the recovery shares go to the custodian
// files; OpenBao unseals itself.
func TestBundledOpenBaoKMS(t *testing.T) {
	ctx := context.Background()
	unseal := "      kms:\n        seal_file: seal.hcl\n        credential_files: [aws-credentials]\n        egress_cidrs: [10.50.0.0/24]\n" +
		"        recovery:\n          shares: 3\n          threshold: 2\n          custodians: [custodians/recovery-1, custodians/recovery-2, custodians/recovery-3]\n"
	d, dir := bundledBaoDecisions(t, unseal)
	base := filepath.Dir(dir)
	if err := os.WriteFile(filepath.Join(base, "seal.hcl"), []byte("seal \"awskms\" {\n  region = \"us-gov-west-1\"\n  kms_key_id = \"alias/fair-openbao\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "aws-credentials"), []byte("[default]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeBaoCluster{unsealed: map[string]bool{}, progress: map[string][]string{}, kms: true}
	e, c, _, _ := newBaoEnv(t, d, f)
	if _, err := e.Credentials(ctx); err != nil {
		t.Fatal(err)
	}
	if f.init.RecoveryShares != 3 || f.init.SecretShares != 0 {
		t.Fatalf("init %+v", f.init)
	}
	seal, ok, _ := c.GetSecret(ctx, credentials.NSOpenBao, BaoSealSecret)
	creds, ok2, _ := c.GetSecret(ctx, credentials.NSOpenBao, BaoSealCredsName)
	if !ok || !ok2 || !strings.Contains(string(seal.Data["seal.hcl"]), "awskms") || string(creds.Data["aws-credentials"]) != "[default]\n" {
		t.Fatalf("seal Secrets %v %v", ok, ok2)
	}
	np := c.objs["NetworkPolicy/openbao/"+baoKMSEgress]
	if np == nil || !strings.Contains(fmt.Sprint(np), "10.50.0.0/24") {
		t.Fatalf("KMS egress %v", np)
	}
	for i := range 3 {
		if b, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("recovery-%d", i+1))); /* #nosec G304 -- the test's file */ err != nil || strings.TrimSpace(string(b)) != f.shares[i] {
			t.Errorf("recovery share %d", i+1)
		}
	}
	// A seal stanza holding a secret is refused.
	if err := os.WriteFile(filepath.Join(base, "seal.hcl"), []byte("seal \"awskms\" {\n  secret_key = \"AKIAABCDEFGHIJKLMNOP\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.kmsSeal(); err == nil {
		t.Error("a seal stanza with a secret accepted")
	}
}

func TestDecodeRootToken(t *testing.T) {
	otp := "abcdefghijklmnopqrstuvwxyz0123"
	tok := "s.0123456789abcdefghijklmnopqr"
	enc := make([]byte, len(otp))
	for i := range enc {
		enc[i] = tok[i] ^ otp[i]
	}
	got, err := DecodeRootToken(base64.RawStdEncoding.EncodeToString(enc), otp)
	if err != nil || got != tok {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := DecodeRootToken(base64.RawStdEncoding.EncodeToString(enc[1:]), otp); err == nil {
		t.Error("a length mismatch accepted")
	}
}
