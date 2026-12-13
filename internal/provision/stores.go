package provision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/objstore"
)

// BucketStore is a bucket's client (objstore.Store).
type BucketStore interface {
	CreateBucket(ctx context.Context, lock bool) error
	CheckBucket(ctx context.Context) error
	CheckVersioned(ctx context.Context) error
}

// Accounts is the bundled versitygw's account administration (its admin
// API, ADR-020's T-07 findings: role "user" accounts, each owning one
// bucket; the root account is the only admin).
type Accounts interface {
	Users(ctx context.Context) ([]string, error) // access key ids
	CreateUser(ctx context.Context, access, secret string) error
	SetOwner(ctx context.Context, bucket, owner string) error
}

// StoreClients opens the object-store clients (Env.Stores; nil: these).
type StoreClients interface {
	Bucket(endpoint, bucket, region, access, secret string, ca []byte) (BucketStore, error)
	Accounts(endpoint, access, secret string, ca []byte) (Accounts, error)
}

type realStores struct{}

func (realStores) Bucket(endpoint, bucket, region, access, secret string, ca []byte) (BucketStore, error) {
	return objstore.NewStatic(objstore.Config{Endpoint: endpoint, Bucket: bucket, Region: region}, access, secret, ca)
}

func (realStores) Accounts(endpoint, access, secret string, ca []byte) (Accounts, error) {
	return NewVersityAdmin(endpoint, access, secret, ca)
}

// VersityAdmin is versitygw's admin API (PATCH /create-user, /list-users,
// /change-bucket-owner, signed with SigV4 as the root account) over TLS
// 1.2 or later with the store's CA, no proxy, no redirects.
type VersityAdmin struct {
	base           *url.URL
	access, secret string
	client         *http.Client
}

// NewVersityAdmin returns the admin client for endpoint (host:port).
func NewVersityAdmin(endpoint, access, secret string, ca []byte) (*VersityAdmin, error) {
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return nil, fmt.Errorf("provision: versitygw endpoint %q: %w", endpoint, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("provision: the object store's CA holds no certificate")
	}
	return newVersityAdmin(&url.URL{Scheme: "https", Host: endpoint}, access, secret,
		&http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}), nil
}

func newVersityAdmin(base *url.URL, access, secret string, tr http.RoundTripper) *VersityAdmin {
	return &VersityAdmin{base: base, access: access, secret: secret, client: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("provision: the object store redirected")
		}}}
}

func (v *VersityAdmin) do(ctx context.Context, path string, q url.Values, body []byte) ([]byte, error) {
	u := *v.base
	u.Path, u.RawQuery = path, q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, u.String(), bytes.NewReader(body)) // #nosec G704 -- the bundled store
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	req = signer.SignV4(*req, v.access, v.secret, "", "us-east-1")
	resp, err := v.client.Do(req) // #nosec G704 -- as above
	if err != nil {
		return nil, fmt.Errorf("provision: versitygw %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		var e struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		}
		_ = xml.Unmarshal(out, &e)
		return nil, fmt.Errorf("provision: versitygw %s: status %d: %s %s", path, resp.StatusCode, e.Code, e.Message)
	}
	return out, nil
}

// account is versitygw's auth.Account in its XML form.
type account struct {
	XMLName   xml.Name `xml:"Account"`
	Access    string   `xml:"Access"`
	Secret    string   `xml:"Secret"`
	Role      string   `xml:"Role"`
	UserID    int      `xml:"UserID"`
	GroupID   int      `xml:"GroupID"`
	ProjectID int      `xml:"ProjectID"`
}

// Users implements Accounts.
func (v *VersityAdmin) Users(ctx context.Context) ([]string, error) {
	b, err := v.do(ctx, "/list-users", nil, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Accounts []struct {
			Access string `xml:"Access"`
		} `xml:"Accounts"`
	}
	if err := xml.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("provision: versitygw /list-users: unreadable response")
	}
	var out []string
	for _, a := range r.Accounts {
		out = append(out, a.Access)
	}
	return out, nil
}

// CreateUser implements Accounts: role user (its own bucket only).
func (v *VersityAdmin) CreateUser(ctx context.Context, access, secret string) error {
	b, err := xml.Marshal(account{Access: access, Secret: secret, Role: "user"}) // #nosec G117 -- the admin API's request body, sent only to the store over TLS
	if err != nil {
		return err
	}
	_, err = v.do(ctx, "/create-user", nil, b)
	return err
}

// SetOwner implements Accounts.
func (v *VersityAdmin) SetOwner(ctx context.Context, bucket, owner string) error {
	_, err := v.do(ctx, "/change-bucket-owner/", url.Values{"bucket": {bucket}, "owner": {owner}}, nil)
	return err
}

// bucketSpec is one bucket the platform needs and the Secret holding its
// account.
type bucketSpec struct {
	secret, bucket string
	lock           bool
}

func bucketsOf(d *installer.Decisions) []bucketSpec {
	st := d.Dependencies.ObjectStore
	out := []bucketSpec{{"audit-store", st.AuditBucket, true}, {"report-store", st.ReportBucket, false}, {"backup-store", st.BackupBucketName(), false}}
	if st.WORMBucket != "" {
		out = append(out, bucketSpec{"audit-worm", st.WORMBucket, true})
	}
	return out
}

// stores provisions the buckets (design §3.6; ADR-020).
func (e *Env) stores(ctx context.Context) error {
	sc := e.Stores
	if sc == nil {
		sc = realStores{}
	}
	d := e.Decisions
	st := d.Dependencies.ObjectStore
	if !st.Bundled {
		ak, err := readDecisionFile(d, st.AccessKeyFile)
		if err != nil {
			return err
		}
		sk, err := readDecisionFile(d, st.SecretKeyFile)
		if err != nil {
			return err
		}
		var ca []byte
		if st.CAFile != "" {
			if ca, err = readDecisionFile(d, st.CAFile); err != nil {
				return err
			}
		}
		for _, b := range bucketsOf(d) {
			c, err := sc.Bucket(hostOnly(st.Endpoint), b.bucket, st.Region, trim(ak), trim(sk), ca)
			if err != nil {
				return err
			}
			switch {
			case st.CreateBuckets:
				err = c.CreateBucket(ctx, b.lock)
			case b.lock:
				err = c.CheckBucket(ctx)
			default:
				err = c.CheckVersioned(ctx)
			}
			if err != nil {
				return err
			}
			e.fact("bucket "+b.bucket, map[bool]string{true: "write-once (Object Lock, compliance mode)", false: "versioned"}[b.lock])
		}
		return nil
	}
	if err := e.waitReady(ctx, "apps/v1", "Deployment", credentials.NSObjects, "versitygw"); err != nil {
		return err
	}
	addr, stop, err := e.Cluster.Forward(ctx, credentials.NSObjects, "versitygw", 443)
	if err != nil {
		return err
	}
	defer stop()
	root, err := e.entry(ctx, credentials.NSObjects, "versitygw-root")
	if err != nil {
		return err
	}
	ca, err := secretData(ctx, e.Cluster, credentials.NSObjects, "versitygw-tls", "ca.crt")
	if err != nil {
		return err
	}
	rak, rsk := string(root["access-key-id"]), string(root["secret-access-key"])
	admin, err := sc.Accounts(addr, rak, rsk, ca)
	if err != nil {
		return err
	}
	users, err := admin.Users(ctx)
	if err != nil {
		return err
	}
	for _, b := range bucketsOf(d) {
		acct, err := e.entry(ctx, credentials.NSPlatform, b.secret)
		if err != nil {
			return err
		}
		ak, sk := string(acct["access-key"]), string(acct["secret-key"])
		if !slices.Contains(users, ak) {
			if err := admin.CreateUser(ctx, ak, sk); err != nil {
				return err
			}
		}
		c, err := sc.Bucket(addr, b.bucket, "", rak, rsk, ca)
		if err != nil {
			return err
		}
		if err := c.CreateBucket(ctx, b.lock); err != nil {
			return err
		}
		if err := admin.SetOwner(ctx, b.bucket, ak); err != nil {
			return err
		}
		kind := "versioned"
		if b.lock {
			kind = "write-once (Object Lock, compliance mode)"
		}
		e.fact("bucket "+b.bucket, kind+", owned by its own account ("+b.secret+")")
	}
	return nil
}

// hostOnly strips a URL to host:port (443 by default).
func hostOnly(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.Port() == "" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return strings.TrimSpace(u.Host)
}
