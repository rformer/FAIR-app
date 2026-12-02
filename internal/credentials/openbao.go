package credentials

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/config"
)

// OpenBao is a KV v2 client for the key store (design §3.6): it writes
// entries with check-and-set 0, so it never replaces one, over HTTPS with
// TLS 1.2 or later and the store's CA only, with no proxy and no redirects
// (the token is sent to the configured address only). Errors carry status
// codes and OpenBao's messages, never an entry's data.
type OpenBao struct {
	addr   *url.URL
	mount  string
	token  string
	client *http.Client
}

// KVMount is the KV v2 mount the agents' templates read (secret/data/fair/...).
const KVMount = "secret"

// NewOpenBao returns a client for address (https://host:port) trusting the
// PEM CA in caFile, authenticated by the token in tokenFile.
func NewOpenBao(address, caFile, tokenFile string) (*OpenBao, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("credentials: the OpenBao address is an https URL with no path")
	}
	ca, err := os.ReadFile(caFile) // #nosec G304 -- the CA file the decisions name
	if err != nil {
		return nil, fmt.Errorf("credentials: OpenBao CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("credentials: the OpenBao CA file holds no certificate")
	}
	tok, err := config.ReadSecretFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("credentials: OpenBao token: %w", err)
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, ForceAttemptHTTP2: true}
	return newOpenBao(u, tok, tr), nil
}

// NewOpenBaoToken is NewOpenBao with the CA and the token in memory: the
// bundled OpenBao through fairctl's port-forward, with the token fairctl
// holds while it runs (F-014 T-18c).
func NewOpenBaoToken(address string, ca []byte, token string) (*OpenBao, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("credentials: the OpenBao address is an https URL with no path")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("credentials: the OpenBao CA holds no certificate")
	}
	if token == "" {
		return nil, errors.New("credentials: no OpenBao token")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, ForceAttemptHTTP2: true}
	return newOpenBao(u, token, tr), nil
}

func newOpenBao(u *url.URL, token string, tr http.RoundTripper) *OpenBao {
	return &OpenBao{addr: u, mount: KVMount, token: token, client: &http.Client{
		Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("credentials: OpenBao redirected") },
	}}
}

func (o *OpenBao) do(ctx context.Context, method, kind, path string, body any) (int, []byte, error) {
	if !pathRE.MatchString(path) {
		return 0, nil, fmt.Errorf("credentials: bad OpenBao path %q", path)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := *o.addr
	u.Path = "/v1/" + o.mount + "/" + kind + "/" + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd) // #nosec G704 -- the key store address the decisions name
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Token", o.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.client.Do(req) // #nosec G704 -- as above; no redirects followed
	if err != nil {
		return 0, nil, fmt.Errorf("credentials: OpenBao %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, err
}

// apiError is OpenBao's error body; only its messages are reported.
func apiError(method, path string, status int, b []byte) error {
	var e struct {
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(b, &e)
	return fmt.Errorf("credentials: OpenBao %s %s: status %d: %s", method, path, status, strings.Join(e.Errors, "; "))
}

// GetKV implements KV.
func (o *OpenBao) GetKV(ctx context.Context, path string) (map[string]string, bool, error) {
	status, b, err := o.do(ctx, http.MethodGet, "data", path, nil)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, apiError("GET", path, status, nil)
	}
	var r struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, false, fmt.Errorf("credentials: OpenBao GET %s: unreadable response", path)
	}
	if r.Data.Data == nil {
		return nil, false, nil // the latest version is deleted
	}
	return r.Data.Data, true, nil
}

// CreateKV implements KV.
func (o *OpenBao) CreateKV(ctx context.Context, path string, data map[string]string) error {
	status, b, err := o.do(ctx, http.MethodPost, "data", path, map[string]any{"options": map[string]any{"cas": 0}, "data": data})
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusOK || status == http.StatusNoContent:
		return nil
	case status == http.StatusBadRequest && bytes.Contains(b, []byte("check-and-set")):
		return ErrExists
	}
	return apiError("POST", path, status, b)
}

// DeleteKV implements KV.
func (o *OpenBao) DeleteKV(ctx context.Context, path string) error {
	status, b, err := o.do(ctx, http.MethodDelete, "metadata", path, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNoContent || status == http.StatusOK || status == http.StatusNotFound {
		return nil
	}
	return apiError("DELETE", path, status, b)
}
