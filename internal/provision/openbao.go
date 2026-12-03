package provision

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/config"
	"github.com/rformer/fair-app/internal/credentials"
)

// OpenBaoAdmin is the administrative access to the OpenBao key store that
// configuring it needs: reads and writes of its API (sys/, auth/). BaoAdmin
// implements it; tests use a fake.
type OpenBaoAdmin interface {
	// Read returns the response's data (or the whole body when it has no
	// data field), or found false.
	Read(ctx context.Context, path string) (data map[string]any, found bool, err error)
	// Write writes body at path.
	Write(ctx context.Context, path string, body map[string]any) error
}

// BaoAdmin is OpenBaoAdmin over HTTPS: TLS 1.2 or later with the store's
// CA only, no proxy, no redirects (the token goes to the configured
// address only); errors carry status codes and OpenBao's messages.
type BaoAdmin struct {
	addr   *url.URL
	token  string
	client *http.Client
}

// NewBaoAdmin returns the administrative client for address with the CA
// in caFile and the token in tokenFile (the decisions' key_store).
func NewBaoAdmin(address, caFile, tokenFile string) (*BaoAdmin, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("provision: the OpenBao address is an https URL with no path")
	}
	ca, err := os.ReadFile(caFile) // #nosec G304 -- the CA file the decisions name
	if err != nil {
		return nil, fmt.Errorf("provision: OpenBao CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("provision: the OpenBao CA file holds no certificate")
	}
	tok, err := config.ReadSecretFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("provision: OpenBao token: %w", err)
	}
	return newBaoAdmin(u, tok, &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}), nil
}

// NewBaoAdminToken is NewBaoAdmin with the CA and the token in memory (the
// bundled OpenBao, F-014 T-18c).
func NewBaoAdminToken(address string, ca []byte, token string) (*BaoAdmin, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("provision: the OpenBao address is an https URL with no path")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("provision: the OpenBao CA holds no certificate")
	}
	return newBaoAdmin(u, token, &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}), nil
}

func newBaoAdmin(u *url.URL, token string, tr http.RoundTripper) *BaoAdmin {
	return &BaoAdmin{addr: u, token: token, client: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("provision: OpenBao redirected") }}}
}

var baoPathRE = regexp.MustCompile(`^(sys|auth)(/[a-z0-9][a-z0-9_.-]*)+$`)

func (b *BaoAdmin) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if !baoPathRE.MatchString(path) {
		return 0, nil, fmt.Errorf("provision: bad OpenBao path %q", path)
	}
	var rd io.Reader
	if body != nil {
		j, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(j)
	}
	u := *b.addr
	u.Path = "/v1/" + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd) // #nosec G704 -- the key store the decisions name
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Token", b.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(req) // #nosec G704 -- as above; no redirects followed
	if err != nil {
		return 0, nil, fmt.Errorf("provision: OpenBao %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, out, err
}

func baoError(method, path string, status int, b []byte) error {
	var e struct {
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(b, &e)
	return fmt.Errorf("provision: OpenBao %s %s: status %d: %s", method, path, status, strings.Join(e.Errors, "; "))
}

// Read implements OpenBaoAdmin.
func (b *BaoAdmin) Read(ctx context.Context, path string) (map[string]any, bool, error) {
	status, body, err := b.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, baoError("GET", path, status, body)
	}
	var r map[string]any
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, false, fmt.Errorf("provision: OpenBao GET %s: unreadable response", path)
	}
	if d, ok := r["data"].(map[string]any); ok {
		return d, true, nil
	}
	return r, true, nil
}

// Write implements OpenBaoAdmin.
func (b *BaoAdmin) Write(ctx context.Context, path string, body map[string]any) error {
	status, out, err := b.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return baoError("POST", path, status, out)
	}
	return nil
}

// The agents' auth path (deploy/k8s/keys/openbao/*.hcl: method
// "kubernetes" at auth/kubernetes) and their tokens' audience.
const (
	AuthPath      = "kubernetes"
	AgentAudience = "openbao"
	agentTokenTTL = "10m"
)

// configureOpenBao configures the OpenBao key store (design §3.6, decided
// 2026-11-28; T-08's "Kubernetes access: none"): the KV v2 mount the
// agents read, one policy per role (credentials.Policy), and at
// auth/kubernetes a JWT auth method validating the agents' projected
// ServiceAccount tokens (audience openbao) offline with the cluster's
// service-account issuer keys, one role per ServiceAccount, so OpenBao
// needs no TokenReview right. An existing Kubernetes auth method there (a
// store configured by hand, docs/install/keys.md) gets the same roles in
// its own form. Then the openbao-ca ConfigMap the agents mount. Every
// write is idempotent.
func (e *Env) configureOpenBao(ctx context.Context) error {
	a := e.OpenBao
	mounts, _, err := a.Read(ctx, "sys/mounts")
	if err != nil {
		return err
	}
	if m, ok := mounts[credentials.KVMount+"/"].(map[string]any); ok {
		if str(m, "type") != "kv" || str(m, "options", "version") != "2" {
			return fmt.Errorf("provision: OpenBao's %s/ mount is not KV version 2", credentials.KVMount)
		}
	} else if err := a.Write(ctx, "sys/mounts/"+credentials.KVMount, map[string]any{"type": "kv", "options": map[string]any{"version": "2"},
		"description": "FAIR Risk Platform keys and credentials (fairctl)"}); err != nil {
		return err
	}
	for _, r := range credentials.Roles() {
		if err := a.Write(ctx, "sys/policies/acl/fair-"+r.Name, map[string]any{"policy": credentials.Policy(r.Name)}); err != nil {
			return err
		}
	}
	kind, err := e.authMethod(ctx, a)
	if err != nil {
		return err
	}
	switch kind {
	case "jwt":
		for _, r := range credentials.Roles() {
			if err := a.Write(ctx, "auth/"+AuthPath+"/role/fair-"+r.Name, map[string]any{
				"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{AgentAudience},
				"bound_subject":  "system:serviceaccount:" + credentials.NSPlatform + ":" + r.ServiceAccount,
				"token_policies": []string{"fair-" + r.Name}, "token_ttl": agentTokenTTL, "token_max_ttl": agentTokenTTL,
				"token_no_default_policy": true,
			}); err != nil {
				return err
			}
		}
	case "kubernetes":
		for _, r := range credentials.Roles() {
			if err := a.Write(ctx, "auth/"+AuthPath+"/role/fair-"+r.Name, map[string]any{
				"bound_service_account_names": []string{r.ServiceAccount}, "bound_service_account_namespaces": []string{credentials.NSPlatform},
				"audience": AgentAudience, "token_policies": []string{"fair-" + r.Name}, "token_ttl": agentTokenTTL, "token_max_ttl": agentTokenTTL,
				"token_no_default_policy": true,
			}); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("provision: OpenBao's auth/%s is a %q method, neither jwt nor kubernetes", AuthPath, kind)
	}
	e.fact("openbao", fmt.Sprintf("KV v2 at %s/, %d policies, %s auth at auth/%s with a role per ServiceAccount", credentials.KVMount, len(credentials.Roles()), kind, AuthPath))
	ca := e.baoCA // the bundled OpenBao's (openbao-tls)
	if !e.Decisions.Dependencies.OpenBao.Bundled {
		if ca, err = readDecisionFile(e.Decisions, e.Decisions.KeyStore.CAFile); err != nil {
			return err
		}
	}
	if err := e.Cluster.ApplyConfigMap(ctx, credentials.NSPlatform, "openbao-ca", map[string]string{"app.kubernetes.io/managed-by": FieldManager,
		"app.kubernetes.io/part-of": "fair-platform"}, map[string]string{"ca.crt": string(ca)}); err != nil {
		return err
	}
	return nil
}

// authMethod makes sure an auth method is mounted at auth/kubernetes (a
// JWT method when there is none) and, for a JWT method, writes its
// configuration: the cluster's service-account issuer and its keys. It
// returns the method's type.
func (e *Env) authMethod(ctx context.Context, a OpenBaoAdmin) (string, error) {
	auths, _, err := a.Read(ctx, "sys/auth")
	if err != nil {
		return "", err
	}
	kind := "jwt"
	if m, ok := auths[AuthPath+"/"].(map[string]any); ok {
		kind = str(m, "type")
	} else if err := a.Write(ctx, "sys/auth/"+AuthPath, map[string]any{"type": "jwt",
		"description": "FAIR Risk Platform agents: projected ServiceAccount tokens validated offline (fairctl)"}); err != nil {
		return "", err
	}
	if kind != "jwt" {
		return kind, nil
	}
	issuer, jwks, err := e.Cluster.IssuerKeys(ctx)
	if err != nil {
		return "", err
	}
	pems, err := JWKSToPEM(jwks)
	if err != nil {
		return "", err
	}
	if err := a.Write(ctx, "auth/"+AuthPath+"/config", map[string]any{"jwt_validation_pubkeys": pems, "bound_issuer": issuer}); err != nil {
		return "", err
	}
	return kind, nil
}

// F-014 T-18e (design §3.6 "Root tokens for later runs", D-OQ9): a later
// fairctl run reaches the bundled OpenBao's authenticated
// sys/generate-root-token endpoints (OpenBao 2.6's replacement for the
// deprecated, unauthenticated sys/generate-root, which stays off) through
// the ServiceAccount below: fairctl, with the administrator's cluster
// access, requests a ten-minute token for it (audience
// GenerateRootAudience), logs in at auth/kubernetes with role
// GenerateRootRole and receives a five-minute OpenBao token whose only
// policy is GenerateRootPolicy. That token cannot read or write anything
// but a root-token generation, which still needs the threshold of the
// custodians' shares; nothing is stored, and both tokens are revoked or
// expire when the run ends.
const (
	GenerateRootRole     = "fair-generate-root"
	GenerateRootSA       = "fairctl-generate-root"
	GenerateRootAudience = "openbao-generate-root"
	generateRootTTL      = "5m"
	generateRootJWTTTL   = 10 * time.Minute // TokenRequest's minimum
)

// GenerateRootPolicy is the generate-root role's only policy: the
// authenticated root-token generation and revoking its own token.
const GenerateRootPolicy = `# fairctl's root-token generation (F-014 T-18e): nothing else.
path "sys/generate-root-token/attempt" {
  capabilities = ["create", "read", "update", "delete"]
}
path "sys/generate-root-token/update" {
  capabilities = ["create", "update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
`

// generateRootAccess sets up the bundled OpenBao for later runs' root
// tokens (idempotent; run with the root token of every run): the policy,
// the JWT role bound to the ServiceAccount openbao/fairctl-generate-root
// and the audience, and the ServiceAccount (no secrets, no pod mounts it).
func (e *Env) generateRootAccess(ctx context.Context) error {
	a := e.OpenBao
	kind, err := e.authMethod(ctx, a)
	if err != nil {
		return err
	}
	if kind != "jwt" {
		return fmt.Errorf("provision: the bundled OpenBao's auth/%s is a %q method, not fairctl's jwt", AuthPath, kind)
	}
	if err := a.Write(ctx, "sys/policies/acl/"+GenerateRootRole, map[string]any{"policy": GenerateRootPolicy}); err != nil {
		return err
	}
	if err := a.Write(ctx, "auth/"+AuthPath+"/role/"+GenerateRootRole, map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{GenerateRootAudience},
		"bound_subject":  "system:serviceaccount:" + credentials.NSOpenBao + ":" + GenerateRootSA,
		"token_policies": []string{GenerateRootRole}, "token_ttl": generateRootTTL, "token_max_ttl": generateRootTTL,
		"token_no_default_policy": true, "token_type": "service",
	}); err != nil {
		return err
	}
	sa := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"name": GenerateRootSA, "namespace": credentials.NSOpenBao,
			"labels": map[string]any{"app.kubernetes.io/managed-by": FieldManager, "app.kubernetes.io/part-of": "fair-platform"}},
		"automountServiceAccountToken": false}
	return e.Cluster.Apply(ctx, []map[string]any{sa})
}

// issuerOf reads the issuer of an OpenID discovery document.
func issuerOf(b []byte) (string, error) {
	var d struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(b, &d); err != nil || d.Issuer == "" {
		return "", errors.New("provision: the service-account issuer's discovery document names no issuer")
	}
	return d.Issuer, nil
}

// JWKSToPEM converts a JWKS (the service-account issuer's keys: RSA or
// ECDSA) into PEM public keys, the JWT auth method's validation keys.
func JWKSToPEM(jwks []byte) ([]string, error) {
	var set struct {
		Keys []struct {
			Kty, Use, N, E, Crv, X, Y string
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &set); err != nil {
		return nil, fmt.Errorf("provision: the issuer's JWKS: %w", err)
	}
	dec := func(s string) (*big.Int, error) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(b) == 0 {
			return nil, errors.New("provision: a JWKS key value is not base64url")
		}
		return new(big.Int).SetBytes(b), nil
	}
	var out []string
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		var pub any
		switch k.Kty {
		case "RSA":
			n, err := dec(k.N)
			if err != nil {
				return nil, err
			}
			e, err := dec(k.E)
			if err != nil || !e.IsInt64() {
				return nil, errors.New("provision: a JWKS RSA exponent is not usable")
			}
			if n.BitLen() < 2048 {
				return nil, errors.New("provision: a JWKS RSA key is shorter than 2048 bits")
			}
			pub = &rsa.PublicKey{N: n, E: int(e.Int64())}
		case "EC":
			var c elliptic.Curve
			switch k.Crv {
			case "P-256":
				c = elliptic.P256()
			case "P-384":
				c = elliptic.P384()
			case "P-521":
				c = elliptic.P521()
			default:
				return nil, fmt.Errorf("provision: JWKS curve %q", k.Crv)
			}
			x, err := dec(k.X)
			if err != nil {
				return nil, err
			}
			y, err := dec(k.Y)
			if err != nil {
				return nil, err
			}
			// The point is checked by parsing its encoding.
			byteLen := (c.Params().BitSize + 7) / 8
			if x.BitLen() > byteLen*8 || y.BitLen() > byteLen*8 {
				return nil, errors.New("provision: a JWKS EC coordinate is too long")
			}
			raw := append([]byte{4}, append(x.FillBytes(make([]byte, byteLen)), y.FillBytes(make([]byte, byteLen))...)...)
			ek, err := ecdsa.ParseUncompressedPublicKey(c, raw)
			if err != nil {
				return nil, fmt.Errorf("provision: a JWKS EC key: %w", err)
			}
			pub = ek
		default:
			return nil, fmt.Errorf("provision: JWKS key type %q", k.Kty)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, err
		}
		out = append(out, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	}
	if len(out) == 0 {
		return nil, errors.New("provision: the issuer's JWKS holds no signing key")
	}
	return out, nil
}
