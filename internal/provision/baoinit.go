package provision

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
)

// F-014 T-18c (design §3.6 "Bundled OpenBao initialization", D-OQ9;
// F-014-AC-10, AC-11): fairctl initializes the bundled OpenBao and unseals
// it, as the decisions' dependencies.openbao.unseal says:
//
//   - shamir: OpenBao is initialized with Shamir key shares; each share is
//     written to its custodian path as a new file, mode 0600 (the file is
//     reserved empty before OpenBao is initialized, so a share is never
//     lost to an unwritable path), never printed, logged or recorded; the
//     servers are unsealed with threshold shares. After a server restarts,
//     its custodians unseal it (docs/install/keys.md).
//   - kms: the seal stanza and its credential files go into Secrets of
//     namespace openbao (openbao-seal, openbao-seal-credentials), mounted
//     by the StatefulSet (deploy/bundled/openbao), with an egress rule to
//     the KMS's ranges; OpenBao unseals itself; the recovery keys' shares
//     are written to their custodian paths like Shamir's.
//
// OpenBao's root token is held in memory while fairctl runs (the
// configuration of step 4, the role passwords of steps 5 and 8) and
// revoked when it ends (Env.Close). A resumed install generates a root
// token from the custodian files through the authenticated
// sys/generate-root-token endpoints (F-014 T-18e: logged in as the
// ServiceAccount openbao/fairctl-generate-root, openbao.go's
// generateRootAccess; the unauthenticated sys/generate-root endpoints stay
// off) and revokes it likewise. Nothing here writes a key or a token
// anywhere else.

// The bundled OpenBao's objects (deploy/bundled/openbao).
const (
	baoStatefulSet   = "openbao"
	baoService       = "openbao"
	baoPort          = 8200
	baoTLSSecret     = "openbao-tls"              // #nosec G101 -- a Secret's name
	BaoSealSecret    = "openbao-seal"             // #nosec G101 -- a Secret's name: the KMS seal stanza (seal.hcl)
	BaoSealCredsName = "openbao-seal-credentials" // #nosec G101 -- a Secret's name: the files it reads, at /openbao/seal
	baoKMSEgress     = "openbao-egress-kms"
	baoSelector      = "app.kubernetes.io/name=openbao"
)

// BaoSealStatus is a server's sys/seal-status.
type BaoSealStatus struct {
	Type        string `json:"type"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	T           int    `json:"t"`
	N           int    `json:"n"`
	Progress    int    `json:"progress"`
}

// BaoInit is sys/init's request: Shamir shares, or a KMS seal's recovery
// shares.
type BaoInit struct {
	SecretShares      int `json:"secret_shares,omitempty"`
	SecretThreshold   int `json:"secret_threshold,omitempty"`
	RecoveryShares    int `json:"recovery_shares,omitempty"`
	RecoveryThreshold int `json:"recovery_threshold,omitempty"`
}

// BaoServer is one bundled OpenBao server's bootstrap API (BaoHTTP; tests
// use a fake): the unauthenticated seal endpoints, the JWT login, and the
// authenticated root-token generation.
type BaoServer interface {
	SealStatus(ctx context.Context) (BaoSealStatus, error)
	// Init returns the shares (base64: unseal keys, or the recovery keys
	// with a KMS seal) and the root token.
	Init(ctx context.Context, req BaoInit) (shares []string, root string, err error)
	Unseal(ctx context.Context, share string) (BaoSealStatus, error)
	// Login logs in at auth/kubernetes with role and a ServiceAccount
	// token and returns OpenBao's token.
	Login(ctx context.Context, role, jwt string) (string, error)
	// GenerateRoot generates a root token from threshold shares through
	// sys/generate-root-token, authenticated with token.
	GenerateRoot(ctx context.Context, token string, shares []string) (string, error)
	// RevokeSelf revokes token.
	RevokeSelf(ctx context.Context, token string) error
}

// BaoHTTP is BaoServer over HTTPS (TLS 1.2 or later, the bundled OpenBao's
// CA only, no proxy, no redirects). Errors carry status codes and
// OpenBao's messages, never a request's or response's secrets.
type BaoHTTP struct {
	addr   *url.URL
	client *http.Client
}

// NewBaoHTTP returns the bootstrap client for address trusting ca.
func NewBaoHTTP(address string, ca []byte) (*BaoHTTP, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("provision: the OpenBao address is an https URL")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("provision: the OpenBao CA holds no certificate")
	}
	return &BaoHTTP{addr: u, client: &http.Client{Timeout: 30 * time.Second,
		Transport:     &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("provision: OpenBao redirected") }}}, nil
}

func (b *BaoHTTP) call(ctx context.Context, method, path string, body, out any) error {
	return b.callAs(ctx, "", method, path, body, out)
}

// callAs is call with an OpenBao token (none when empty).
func (b *BaoHTTP) callAs(ctx context.Context, token, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		j, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(j)
	}
	u := *b.addr
	u.Path = "/v1/" + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd) // #nosec G704 -- the bundled OpenBao through fairctl's port-forward
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := b.client.Do(req) // #nosec G704 -- as above; no redirects followed
	if err != nil {
		return fmt.Errorf("provision: OpenBao %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return baoError(method, path, resp.StatusCode, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("provision: OpenBao %s %s: unreadable response", method, path)
		}
	}
	return nil
}

// SealStatus implements BaoServer.
func (b *BaoHTTP) SealStatus(ctx context.Context) (BaoSealStatus, error) {
	var s BaoSealStatus
	err := b.call(ctx, http.MethodGet, "sys/seal-status", nil, &s)
	return s, err
}

// Init implements BaoServer.
func (b *BaoHTTP) Init(ctx context.Context, req BaoInit) ([]string, string, error) {
	var r struct {
		Keys         []string `json:"keys_base64"`
		RecoveryKeys []string `json:"recovery_keys_base64"`
		RootToken    string   `json:"root_token"`
	}
	if err := b.call(ctx, http.MethodPut, "sys/init", req, &r); err != nil {
		return nil, "", err
	}
	shares := r.Keys
	if req.RecoveryShares > 0 {
		shares = r.RecoveryKeys
	}
	if r.RootToken == "" || len(shares) == 0 {
		return nil, "", errors.New("provision: OpenBao's initialization returned no shares or no root token")
	}
	return shares, r.RootToken, nil
}

// Unseal implements BaoServer.
func (b *BaoHTTP) Unseal(ctx context.Context, share string) (BaoSealStatus, error) {
	var s BaoSealStatus
	err := b.call(ctx, http.MethodPut, "sys/unseal", map[string]any{"key": share}, &s)
	return s, err
}

// Login implements BaoServer.
func (b *BaoHTTP) Login(ctx context.Context, role, jwt string) (string, error) {
	var r struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := b.call(ctx, http.MethodPut, "auth/"+AuthPath+"/login", map[string]any{"role": role, "jwt": jwt}, &r); err != nil {
		return "", err
	}
	if r.Auth.ClientToken == "" {
		return "", errors.New("provision: OpenBao's login returned no token")
	}
	return r.Auth.ClientToken, nil
}

// RevokeSelf implements BaoServer.
func (b *BaoHTTP) RevokeSelf(ctx context.Context, token string) error {
	return b.callAs(ctx, token, http.MethodPut, "auth/token/revoke-self", map[string]any{}, nil)
}

// GenerateRoot implements BaoServer over OpenBao 2.6's authenticated
// sys/generate-root-token endpoints: an attempt with a one-time password
// (an earlier, unfinished attempt is cancelled first), the shares, then
// the encoded token decoded with the password.
func (b *BaoHTTP) GenerateRoot(ctx context.Context, token string, shares []string) (string, error) {
	_ = b.callAs(ctx, token, http.MethodDelete, "sys/generate-root-token/attempt", nil, nil)
	var at struct {
		Data struct {
			Nonce string `json:"nonce"`
			OTP   string `json:"otp"`
		} `json:"data"`
	}
	if err := b.callAs(ctx, token, http.MethodPut, "sys/generate-root-token/attempt", map[string]any{}, &at); err != nil {
		return "", err
	}
	if at.Data.Nonce == "" || at.Data.OTP == "" {
		return "", errors.New("provision: OpenBao's root generation returned no one-time password")
	}
	for _, s := range shares {
		var up struct {
			Data struct {
				Complete     bool   `json:"complete"`
				EncodedToken string `json:"encoded_token"`
			} `json:"data"`
		}
		if err := b.callAs(ctx, token, http.MethodPut, "sys/generate-root-token/update", map[string]any{"key": s, "nonce": at.Data.Nonce}, &up); err != nil {
			return "", err
		}
		if up.Data.Complete {
			return DecodeRootToken(up.Data.EncodedToken, at.Data.OTP)
		}
	}
	return "", errors.New("provision: OpenBao's root generation did not complete with the threshold of shares")
}

// DecodeRootToken decodes sys/generate-root's encoded token: base64 of the
// token XOR the one-time password.
func DecodeRootToken(encoded, otp string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil {
		return "", errors.New("provision: OpenBao's encoded root token is not base64")
	}
	if len(raw) != len(otp) {
		return "", errors.New("provision: OpenBao's encoded root token and one-time password differ in length")
	}
	out := make([]byte, len(raw))
	for i := range raw {
		out[i] = raw[i] ^ otp[i]
	}
	return string(out), nil
}

// --- custodian files -------------------------------------------------------

// CheckCustodians checks the decisions' custodian paths (the unseal or
// recovery shares): each directory exists and is accessible to its owner
// only (no group or other permission bits; not checkable on Windows); with
// fresh (OpenBao not yet initialized) no file exists, but for an empty
// reservation of an interrupted install (an empty regular file, mode
// 0600).
func CheckCustodians(d *installer.Decisions, fresh bool) error {
	for _, p := range custodianPaths(d) {
		dir := filepath.Dir(p)
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return fmt.Errorf("provision: the custodian directory %s does not exist", dir)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("provision: the custodian directory %s is accessible to group or others (mode %04o): make it 0700", dir, st.Mode().Perm())
		}
		fi, err := os.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if !fresh {
				return fmt.Errorf("provision: the custodian file %s is missing (OpenBao is initialized: its shares are needed)", p)
			}
		case err != nil:
			return fmt.Errorf("provision: the custodian file %s: %w", p, err)
		case fresh && !reservation(fi):
			return fmt.Errorf("provision: the custodian file %s exists: a share is written only to a new file", p)
		case !fi.Mode().IsRegular():
			return fmt.Errorf("provision: the custodian file %s is not a regular file", p)
		}
	}
	return nil
}

func reservation(fi fs.FileInfo) bool {
	return fi.Mode().IsRegular() && fi.Size() == 0 && (runtime.GOOS == "windows" || fi.Mode().Perm() == 0o600)
}

// custodianPaths are the share paths, resolved against the decisions.
func custodianPaths(d *installer.Decisions) []string {
	var out []string
	for _, c := range d.Dependencies.OpenBao.Unseal.KeyShares().Custodians {
		out = append(out, d.Path(c))
	}
	return out
}

// reserveShares creates each custodian file, empty, mode 0600 (kept if it
// is already such a reservation).
func reserveShares(paths []string) error {
	for _, p := range paths {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a custodian path the decisions name
		if errors.Is(err, fs.ErrExist) {
			if fi, err := os.Lstat(p); err == nil && reservation(fi) {
				continue
			}
		}
		if err != nil {
			return fmt.Errorf("provision: reserving the custodian file %s: %w", p, err)
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// writeShare writes a share into its reserved file and syncs it.
func writeShare(p, share string) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- a custodian path the decisions name, reserved above
	if err != nil {
		return fmt.Errorf("provision: writing the custodian file %s: %w", p, err)
	}
	_, err = f.WriteString(share + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && runtime.GOOS != "windows" {
		err = os.Chmod(p, 0o600)
	}
	if err != nil {
		return fmt.Errorf("provision: writing the custodian file %s: %w", p, err)
	}
	return nil
}

var shareRE = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// readShares reads up to n shares from the custodian files present.
func readShares(paths []string, n int) ([]string, error) {
	var out []string
	for _, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- a custodian path the decisions name
		if err != nil {
			continue
		}
		if s := strings.TrimSpace(string(b)); shareRE.MatchString(s) {
			out = append(out, s)
		}
		if len(out) == n {
			return out, nil
		}
	}
	return nil, fmt.Errorf("provision: %d of the %d shares OpenBao needs are readable at the custodian paths", len(out), n)
}

// --- initialization ----------------------------------------------------------

func (e *Env) baoServer(addr string, ca []byte) (BaoServer, error) {
	if e.BaoServers != nil {
		return e.BaoServers(addr, ca)
	}
	return NewBaoHTTP(addr, ca)
}

func (e *Env) baoClients(addr string, ca []byte, token string) (credentials.KV, OpenBaoAdmin, error) {
	if e.BaoClients != nil {
		return e.BaoClients(addr, ca, token)
	}
	kv, err := credentials.NewOpenBaoToken(addr, ca, token)
	if err != nil {
		return nil, nil, err
	}
	admin, err := NewBaoAdminToken(addr, ca, token)
	if err != nil {
		return nil, nil, err
	}
	return kv, admin, nil
}

// checkBundledOpenBao refuses custodian paths before anything is
// generated (the first thing step 4 does with the bundled OpenBao).
func (e *Env) checkBundledOpenBao(ctx context.Context) error {
	_, found, err := e.Cluster.Get(ctx, "apps/v1", "StatefulSet", credentials.NSOpenBao, baoStatefulSet)
	if err != nil {
		return err
	}
	if err := CheckCustodians(e.Decisions, !found); err != nil && !found {
		return err
	}
	if u := e.Decisions.Dependencies.OpenBao.Unseal; u.KMS != nil {
		_, err := e.kmsSeal()
		return err
	}
	return nil
}

// kmsSeal reads the KMS seal stanza and its credential files.
func (e *Env) kmsSeal() (map[string][]byte, error) {
	k := e.Decisions.Dependencies.OpenBao.Unseal.KMS
	stanza, err := readDecisionFile(e.Decisions, k.SealFile)
	if err != nil {
		return nil, err
	}
	if n := len(regexp.MustCompile(`(?m)^\s*seal\s+"[a-z0-9]+"\s*\{`).FindAll(stanza, -1)); n != 1 {
		return nil, fmt.Errorf("provision: %s holds %d seal blocks, want one", k.SealFile, n)
	}
	for _, l := range strings.Split(string(stanza), "\n") {
		if installer.LooksSecret(l) {
			return nil, fmt.Errorf("provision: %s holds a secret-looking value: put credentials in credential_files and refer to them as /openbao/seal/<file>", k.SealFile)
		}
	}
	files := map[string][]byte{"seal.hcl": stanza}
	for _, c := range k.CredentialFiles {
		b, err := readDecisionFile(e.Decisions, c)
		if err != nil {
			return nil, err
		}
		files["cred/"+filepath.Base(c)] = b
	}
	return files, nil
}

// applyBundledOpenBao applies the bundled OpenBao's objects of the render
// (namespace openbao) and, with a KMS seal, its Secrets and egress rule.
func (e *Env) applyBundledOpenBao(ctx context.Context) error {
	if u := e.Decisions.Dependencies.OpenBao.Unseal; u.KMS != nil {
		files, err := e.kmsSeal()
		if err != nil {
			return err
		}
		stanza := map[string][]byte{"seal.hcl": files["seal.hcl"]}
		creds := map[string][]byte{}
		for k, v := range files {
			if name, ok := strings.CutPrefix(k, "cred/"); ok {
				creds[name] = v
			}
		}
		for name, data := range map[string]map[string][]byte{BaoSealSecret: stanza, BaoSealCredsName: creds} {
			err := e.Cluster.CreateSecret(ctx, credentials.Secret{Namespace: credentials.NSOpenBao, Name: name, Type: "Opaque",
				Labels: map[string]string{"app.kubernetes.io/managed-by": FieldManager, "app.kubernetes.io/part-of": "fair-platform"}, Data: data})
			if err != nil && !errors.Is(err, credentials.ErrExists) {
				return err
			}
		}
		var to []any
		for _, c := range u.KMS.EgressCIDRs {
			to = append(to, map[string]any{"ipBlock": map[string]any{"cidr": c}})
		}
		np := map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": baoKMSEgress, "namespace": credentials.NSOpenBao,
				"labels": map[string]any{"app.kubernetes.io/managed-by": FieldManager, "app.kubernetes.io/part-of": "fair-platform"}},
			"spec": map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "openbao"}},
				"policyTypes": []any{"Egress"},
				"egress":      []any{map[string]any{"to": to, "ports": []any{map[string]any{"port": int64(443), "protocol": "TCP"}}}}}}
		if err := e.Cluster.Apply(ctx, []map[string]any{np}); err != nil {
			return err
		}
	}
	var objs []map[string]any
	for _, o := range e.Release {
		if !isHook(o) && nsOf(o) == credentials.NSOpenBao && kindOf(o) != "Namespace" {
			objs = append(objs, o)
		}
	}
	if len(objs) == 0 {
		return errors.New("provision: the release has no bundled OpenBao (openbao.bundled)")
	}
	if err := e.Cluster.Apply(ctx, objs); err != nil {
		return err
	}
	e.fact("openbao", fmt.Sprintf("%d bundled objects applied", len(objs)))
	return nil
}

// bundledOpenBao brings the bundled OpenBao to an unsealed store and
// builds its clients (e.KV, e.OpenBao): the objects applied when apply is
// set (step 4), the servers running, initialized once (shares to the
// custodian files), unsealed, then a forward to the Service and a root
// token (the initialization's, or generated from the custodian files).
// A no-op once the clients exist.
func (e *Env) bundledOpenBao(ctx context.Context, apply bool) error {
	if e.KV != nil && e.OpenBao != nil {
		return nil
	}
	d := e.Decisions
	u := d.Dependencies.OpenBao.Unseal
	if u == nil {
		return errors.New("provision: the bundled OpenBao needs dependencies.openbao.unseal")
	}
	if apply {
		if err := e.applyBundledOpenBao(ctx); err != nil {
			return err
		}
	}
	ca, err := secretData(ctx, e.Cluster, credentials.NSOpenBao, baoTLSSecret, "ca.crt")
	if err != nil {
		return err
	}
	pods, err := e.baoPods(ctx)
	if err != nil {
		return err
	}
	shares := u.KeyShares()
	paths := custodianPaths(d)

	// Initialize once, through the first server.
	var keys []string
	err = e.withPod(ctx, pods[0], ca, func(s BaoServer) error {
		st, err := e.baoStatus(ctx, s)
		if err != nil {
			return err
		}
		if st.Initialized {
			return nil
		}
		if err := CheckCustodians(d, true); err != nil {
			return err
		}
		if err := reserveShares(paths); err != nil {
			return err
		}
		req := BaoInit{SecretShares: shares.Shares, SecretThreshold: shares.Threshold}
		if u.KMS != nil {
			req = BaoInit{RecoveryShares: shares.Shares, RecoveryThreshold: shares.Threshold}
		}
		got, root, err := s.Init(ctx, req)
		if err != nil {
			return err
		}
		if len(got) != len(paths) {
			return fmt.Errorf("provision: OpenBao returned %d shares, %d were asked for", len(got), len(paths))
		}
		for i, p := range paths {
			if err := writeShare(p, got[i]); err != nil {
				return err
			}
		}
		keys, e.baoToken = got[:shares.Threshold], root
		e.fact("openbao", fmt.Sprintf("initialized (%s): %d shares, threshold %d, each written to its custodian path (mode 0600)",
			u.Method(), shares.Shares, shares.Threshold))
		return nil
	})
	if err != nil {
		return err
	}
	if keys == nil {
		if err := CheckCustodians(d, false); err != nil {
			return err
		}
		if keys, err = readShares(paths, shares.Threshold); err != nil {
			return err
		}
	}

	// Unseal every server (the first is the raft leader; the others join
	// it as they are unsealed, retry_join). A KMS seal unseals itself.
	for _, pod := range pods {
		if err := e.withPod(ctx, pod, ca, func(s BaoServer) error { return e.unseal(ctx, pod, s, keys, u.KMS == nil) }); err != nil {
			return err
		}
	}
	e.fact("openbao", fmt.Sprintf("%d servers unsealed (%s)", len(pods), u.Method()))

	// The store through its Service (any unsealed server), for the
	// process; the token of the initialization or a generated one.
	var addr string
	var stop func()
	err = e.retry(ctx, "a forward to the unsealed OpenBao", func() error {
		var err error
		addr, stop, err = e.Cluster.Forward(ctx, credentials.NSOpenBao, baoService, baoPort)
		return err
	})
	if err != nil {
		return err
	}
	base := "https://" + addr
	if e.baoToken == "" {
		if e.baoToken, err = e.generateRoot(ctx, base, ca, keys); err != nil {
			stop()
			return err
		}
		e.fact("openbao", "a root token generated from the custodian files for this run (revoked when it ends)")
	}
	kv, admin, err := e.baoClients(base, ca, e.baoToken)
	if err != nil {
		stop()
		return err
	}
	e.KV, e.OpenBao, e.baoCA, e.baoStop = kv, admin, ca, stop
	// Later runs' access to sys/generate-root-token, set up (again) while
	// this run holds a root token (F-014 T-18e).
	return e.generateRootAccess(ctx)
}

// generateRoot generates this run's root token (F-014 T-18e): a token for
// the ServiceAccount openbao/fairctl-generate-root, a login with the
// generate-root role, the root-token generation with the custodians'
// shares, then the login's token revoked. Neither token is written
// anywhere.
func (e *Env) generateRoot(ctx context.Context, base string, ca []byte, keys []string) (string, error) {
	s, err := e.baoServer(base, ca)
	if err != nil {
		return "", err
	}
	jwt, err := e.Cluster.ServiceAccountToken(ctx, credentials.NSOpenBao, GenerateRootSA, GenerateRootAudience, generateRootJWTTTL)
	if err != nil {
		return "", err
	}
	login, err := s.Login(ctx, GenerateRootRole, jwt)
	if err != nil {
		return "", fmt.Errorf("%w (OpenBao is initialized, but fairctl cannot log in with role %s to generate a root token: docs/install/keys.md)", err, GenerateRootRole)
	}
	defer func() { _ = s.RevokeSelf(context.WithoutCancel(ctx), login) }()
	return s.GenerateRoot(ctx, login, keys)
}

// baoPods waits for the StatefulSet's servers to run (sealed servers run
// but are not ready) and names them in order.
func (e *Env) baoPods(ctx context.Context) ([]string, error) {
	want := 1
	if ss := find(e.Release, "StatefulSet", credentials.NSOpenBao, baoStatefulSet); ss != nil {
		switch r := dig(ss, "spec", "replicas").(type) {
		case int64:
			want = int(r)
		case float64:
			want = int(r)
		case int:
			want = r
		}
	}
	var pods []string
	err := e.retry(ctx, fmt.Sprintf("%d OpenBao servers running", want), func() error {
		got, err := e.Cluster.Pods(ctx, credentials.NSOpenBao, baoSelector)
		if err != nil {
			return err
		}
		if len(got) < want {
			return fmt.Errorf("%d of %d running", len(got), want)
		}
		sort.Strings(got)
		pods = got
		return nil
	})
	return pods, err
}

// withPod runs f against one server through a port-forward.
func (e *Env) withPod(ctx context.Context, pod string, ca []byte, f func(BaoServer) error) error {
	var addr string
	var stop func()
	err := e.retry(ctx, "a forward to OpenBao server "+pod, func() error {
		var err error
		addr, stop, err = e.Cluster.ForwardPod(ctx, credentials.NSOpenBao, pod, baoPort)
		return err
	})
	if err != nil {
		return err
	}
	defer stop()
	s, err := e.baoServer("https://"+addr, ca)
	if err != nil {
		return err
	}
	return f(s)
}

// baoStatus reads a server's seal status, waiting while it starts.
func (e *Env) baoStatus(ctx context.Context, s BaoServer) (BaoSealStatus, error) {
	var st BaoSealStatus
	err := e.retry(ctx, "OpenBao's seal status", func() error {
		var err error
		st, err = s.SealStatus(ctx)
		return err
	})
	return st, err
}

// unseal unseals one server: with Shamir shares it submits the threshold
// (again when a join resets the progress) until the server reports
// unsealed; with a KMS seal it waits.
func (e *Env) unseal(ctx context.Context, pod string, s BaoServer, keys []string, shamir bool) error {
	return e.retry(ctx, "OpenBao server "+pod+" unsealed", func() error {
		st, err := s.SealStatus(ctx)
		if err != nil {
			return err
		}
		if !st.Sealed && st.Initialized {
			return nil
		}
		if !shamir {
			return errors.New("sealed (waiting for the KMS seal)")
		}
		for _, k := range keys[min(st.Progress, len(keys)):] {
			if st, err = s.Unseal(ctx, k); err != nil {
				return err
			}
			if !st.Sealed {
				return nil
			}
		}
		return errors.New("still sealed")
	})
}

// retry runs f until it succeeds or the timeout passes, every poll.
func (e *Env) retry(ctx context.Context, what string, f func() error) error {
	ctx, cancel := context.WithTimeout(ctx, e.timeout())
	defer cancel()
	t := time.NewTicker(e.poll())
	defer t.Stop()
	var last error
	for {
		if last = f(); last == nil {
			return nil
		}
		var stop backoffStop
		if errors.As(last, &stop) {
			return last
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("provision: waiting for %s: %w", what, last)
		case <-t.C:
		}
	}
}

// Close ends the provisioning's hold on the bundled OpenBao: the root
// token (the initialization's or a generated one) is revoked, the forward
// stopped. fairctl calls it when the command ends.
func (e *Env) Close(ctx context.Context) error {
	var err error
	if e.baoToken != "" && e.OpenBao != nil {
		err = e.OpenBao.Write(ctx, "auth/token/revoke-self", map[string]any{})
		if err == nil {
			e.fact("openbao", "the root token of this run revoked")
		}
	}
	e.baoToken = ""
	if e.baoStop != nil {
		e.baoStop()
		e.baoStop = nil
	}
	if e.Decisions != nil && e.Decisions.Dependencies.OpenBao.Bundled {
		e.KV, e.OpenBao = nil, nil
	}
	return err
}

// BundledOpenBaoReady is the bundled OpenBao's state for a fresh run:
// initialized, every server unsealed, and a token generated from the
// custodian files (tests and fairctl's resume use it through the steps).
func (e *Env) BundledOpenBaoReady(ctx context.Context) error {
	if !e.Decisions.Dependencies.OpenBao.Bundled {
		return errors.New("provision: no bundled OpenBao")
	}
	return e.bundledOpenBao(ctx, false)
}
