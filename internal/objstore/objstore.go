// Package objstore is the platform's S3-compatible object storage client
// (F-002 T-08, design §6.3, §6.7, D4; ADR-012): write-once objects under
// Object Lock in compliance mode, legal holds, versioned reads and deletes,
// and listings. It wraps minio-go so the library can be replaced.
//
// Every object is addressed by key and version: deletes name the version
// they remove, so a delete never just hides an object behind a marker.
// Connections use TLS 1.2 or later; credentials are read from files.
package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Config locates a bucket and the credentials for it.
type Config struct {
	Endpoint      string // host:port, no scheme
	Bucket        string
	Region        string // default us-east-1
	AccessKeyFile string
	SecretKeyFile string
	// WebIdentity selects short-lived credentials from STS for a web
	// identity token in place of the key files (SaaS: the service account's
	// IRSA token, F-012 T-13; ADR-012 amendment 1). The token is read from
	// WebIdentityTokenFile at every exchange (the kubelet rotates it).
	WebIdentity          bool
	WebIdentityTokenFile string
	RoleARN              string
	STSEndpoint          string // https URL; default the region's STS endpoint
	CAFile               string // optional: the store's CA (else the system roots)
	// Plaintext allows HTTP without TLS: development only (Env).
	Plaintext bool
	Env       string // FAIR_ENV
}

// FromEnv reads a Config from <prefix>_ENDPOINT, _BUCKET, _REGION,
// _ACCESS_KEY_FILE, _SECRET_KEY_FILE, _CA_FILE and _PLAINTEXT ("true"). With
// <prefix>_CREDENTIALS=web-identity, credentials come from STS for the token
// in AWS_WEB_IDENTITY_TOKEN_FILE and the role AWS_ROLE_ARN (both set by EKS
// for a service account with a role), at <prefix>_STS_ENDPOINT if set.
func FromEnv(prefix, env string, getenv func(string) string) Config {
	c := Config{
		Endpoint: getenv(prefix + "_ENDPOINT"), Bucket: getenv(prefix + "_BUCKET"), Region: getenv(prefix + "_REGION"),
		AccessKeyFile: getenv(prefix + "_ACCESS_KEY_FILE"), SecretKeyFile: getenv(prefix + "_SECRET_KEY_FILE"),
		CAFile: getenv(prefix + "_CA_FILE"), Plaintext: getenv(prefix+"_PLAINTEXT") == "true", Env: env,
	}
	if getenv(prefix+"_CREDENTIALS") == CredentialsWebIdentity {
		c.WebIdentity = true
		c.WebIdentityTokenFile, c.RoleARN = getenv("AWS_WEB_IDENTITY_TOKEN_FILE"), getenv("AWS_ROLE_ARN")
		c.STSEndpoint = getenv(prefix + "_STS_ENDPOINT")
	}
	return c
}

// CredentialsWebIdentity is <prefix>_CREDENTIALS's value for STS web
// identity credentials.
const CredentialsWebIdentity = "web-identity"

// CredentialsConfigured says whether the environment names a store's
// credentials: both key files, or web identity with its token file and
// role (for install checks).
func CredentialsConfigured(prefix string, getenv func(string) string) error {
	if getenv(prefix+"_CREDENTIALS") == CredentialsWebIdentity {
		if getenv("AWS_WEB_IDENTITY_TOKEN_FILE") == "" || getenv("AWS_ROLE_ARN") == "" {
			return fmt.Errorf("%s_CREDENTIALS=web-identity needs AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN", prefix)
		}
		return nil
	}
	if getenv(prefix+"_ACCESS_KEY_FILE") == "" || getenv(prefix+"_SECRET_KEY_FILE") == "" {
		return fmt.Errorf("%s_ACCESS_KEY_FILE and %s_SECRET_KEY_FILE (or %s_CREDENTIALS=web-identity) are required", prefix, prefix, prefix)
	}
	return nil
}

// Store is one bucket.
type Store struct {
	c      *minio.Client
	bucket string
}

// ErrConfig is returned for an unusable configuration.
var ErrConfig = errors.New("objstore: configuration")

// New checks cfg and returns its Store. It does not contact the store; use
// CheckBucket for that.
func New(cfg Config) (*Store, error) {
	var errs []error
	if cfg.Endpoint == "" || strings.Contains(cfg.Endpoint, "://") {
		errs = append(errs, fmt.Errorf("%w: the endpoint is host:port without a scheme, got %q", ErrConfig, cfg.Endpoint))
	} else if _, _, err := net.SplitHostPort(cfg.Endpoint); err != nil {
		errs = append(errs, fmt.Errorf("%w: endpoint %q: %w", ErrConfig, cfg.Endpoint, err))
	}
	if cfg.Bucket == "" {
		errs = append(errs, fmt.Errorf("%w: a bucket is required", ErrConfig))
	}
	if cfg.Plaintext && cfg.Env != "development" {
		errs = append(errs, fmt.Errorf("%w: plaintext object storage is for development only; use TLS", ErrConfig))
	}
	var access, secret string
	if cfg.WebIdentity {
		errs = append(errs, checkWebIdentity(&cfg)...)
	} else {
		var err error
		if access, err = readCredential(cfg.AccessKeyFile, "access key"); err != nil {
			errs = append(errs, err)
		}
		if secret, err = readCredential(cfg.SecretKeyFile, "secret key"); err != nil {
			errs = append(errs, err)
		}
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile) // #nosec G304 -- operator-supplied CA file
		if err != nil {
			errs = append(errs, fmt.Errorf("%w: CA file: %w", ErrConfig, err))
		} else {
			tlsConf.RootCAs = x509.NewCertPool()
			if !tlsConf.RootCAs.AppendCertsFromPEM(pem) {
				errs = append(errs, fmt.Errorf("%w: the CA file holds no certificate", ErrConfig))
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	region := cfg.Region
	if region == "" {
		region = "us-east-1"
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsConf
	creds := credentials.NewStaticV4(access, secret, "")
	if cfg.WebIdentity {
		var err error
		if creds, err = webIdentity(cfg, tr); err != nil {
			return nil, err
		}
	}
	c, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds: creds, Secure: !cfg.Plaintext, Region: region, Transport: tr,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return &Store{c: c, bucket: cfg.Bucket}, nil
}

// checkWebIdentity checks a web identity configuration and fills in the
// region's STS endpoint.
func checkWebIdentity(cfg *Config) []error {
	var errs []error
	if cfg.WebIdentityTokenFile == "" || cfg.RoleARN == "" {
		errs = append(errs, fmt.Errorf("%w: web identity needs AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN", ErrConfig))
	}
	if cfg.STSEndpoint == "" {
		if cfg.Region == "" {
			return append(errs, fmt.Errorf("%w: web identity needs the region (for its STS endpoint) or an STS endpoint", ErrConfig))
		}
		cfg.STSEndpoint = "https://sts." + cfg.Region + ".amazonaws.com" // GovCloud's regional STS endpoints are FIPS endpoints
	}
	if u, err := url.Parse(cfg.STSEndpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, fmt.Errorf("%w: the STS endpoint must be an https URL, got %q", ErrConfig, cfg.STSEndpoint))
	}
	return errs
}

// webIdentity is STS credentials for the token file, re-read at every
// exchange, over the store's TLS configuration (TLS 1.2 or later).
func webIdentity(cfg Config, tr *http.Transport) (*credentials.Credentials, error) {
	file := cfg.WebIdentityTokenFile
	creds, err := credentials.NewSTSWebIdentity(cfg.STSEndpoint, func() (*credentials.WebIdentityToken, error) {
		tok, err := readCredential(file, "web identity token")
		if err != nil {
			return nil, err
		}
		return &credentials.WebIdentityToken{Token: tok}, nil
	}, func(w *credentials.STSWebIdentity) {
		w.RoleARN = cfg.RoleARN
		w.Client = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return creds, nil
}

func readCredential(file, what string) (string, error) {
	if file == "" {
		return "", fmt.Errorf("%w: the %s file is required", ErrConfig, what)
	}
	b, err := os.ReadFile(file) // #nosec G304 -- operator-supplied credential file
	if err != nil {
		return "", fmt.Errorf("%w: %s file: %w", ErrConfig, what, err)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%w: the %s file is empty", ErrConfig, what)
	}
	return v, nil
}

// ErrNoBucket is returned by CheckBucket and CheckVersioned for a bucket
// that does not exist (F-014 T-15: preflight tells it from a refusal).
var ErrNoBucket = errors.New("objstore: the bucket does not exist")

// ErrNotWORM is returned by CheckBucket for a bucket that cannot hold
// write-once objects.
var ErrNotWORM = errors.New("objstore: the bucket does not have versioning and Object Lock enabled")

// CheckBucket confirms the bucket exists with versioning and Object Lock
// enabled, so a store that cannot keep records write-once is refused at
// startup rather than discovered later.
func (s *Store) CheckBucket(ctx context.Context) error {
	ok, err := s.c.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("objstore: bucket %s: %w", s.bucket, err)
	}
	if !ok {
		return fmt.Errorf("%w (%s)", ErrNoBucket, s.bucket)
	}
	v, err := s.c.GetBucketVersioning(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("%w (%s: versioning: %w)", ErrNotWORM, s.bucket, err)
	}
	if !v.Enabled() {
		return fmt.Errorf("%w (%s: versioning is off)", ErrNotWORM, s.bucket)
	}
	mode, _, _, _, err := s.c.GetObjectLockConfig(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("%w (%s: object lock: %w)", ErrNotWORM, s.bucket, err)
	}
	if mode != "Enabled" {
		return fmt.Errorf("%w (%s: object lock %q)", ErrNotWORM, s.bucket, mode)
	}
	return nil
}

// ErrNotVersioned is returned by CheckVersioned for a bucket without
// versioning.
var ErrNotVersioned = errors.New("objstore: the bucket does not have versioning enabled")

// CheckVersioned is CheckBucket for stores whose objects are deleted on a
// schedule (F-010's report store, design §1): the bucket must exist and be
// versioned, so each write has a version to record and delete; Object Lock
// is not required.
func (s *Store) CheckVersioned(ctx context.Context) error {
	ok, err := s.c.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("objstore: bucket %s: %w", s.bucket, err)
	}
	if !ok {
		return fmt.Errorf("%w (%s)", ErrNoBucket, s.bucket)
	}
	v, err := s.c.GetBucketVersioning(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("%w (%s: %w)", ErrNotVersioned, s.bucket, err)
	}
	if !v.Enabled() {
		return fmt.Errorf("%w (%s)", ErrNotVersioned, s.bucket)
	}
	return nil
}

// Bucket is the store's bucket name (for labels: never a credential).
func (s *Store) Bucket() string { return s.bucket }

// Version names one version of an object.
type Version struct {
	Key, VersionID string
}

// Put writes data under key, locked in compliance mode until retainUntil
// (zero: not locked), and returns the new version. S3 requires a body
// checksum on Object Lock writes; Content-MD5 is the one every
// S3-compatible store accepts. It checks transport only (ADR-012): the
// trail's integrity is SHA-256, and callers read archives back with Digest.
func (s *Store) Put(ctx context.Context, key string, data []byte, retainUntil time.Time) (Version, error) {
	return s.PutStream(ctx, key, bytes.NewReader(data), int64(len(data)), retainUntil)
}

// PutStream is Put for size bytes read from r (an export bundle spooled to
// a file, F-002 T-15); large objects are uploaded in parts.
func (s *Store) PutStream(ctx context.Context, key string, r io.Reader, size int64, retainUntil time.Time) (Version, error) {
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream", SendContentMd5: true}
	if !retainUntil.IsZero() {
		opts.Mode = minio.Compliance
		opts.RetainUntilDate = retainUntil.UTC()
	}
	info, err := s.c.PutObject(ctx, s.bucket, key, r, size, opts)
	if err != nil {
		return Version{}, fmt.Errorf("objstore: put %s: %w", key, err)
	}
	if info.VersionID == "" {
		return Version{}, fmt.Errorf("%w (put %s returned no version)", ErrNotWORM, key)
	}
	return Version{Key: key, VersionID: info.VersionID}, nil
}

// MaxGet bounds Get; read larger objects with Open.
const MaxGet = 256 << 20

// Get reads one version (at most MaxGet bytes).
func (s *Store) Get(ctx context.Context, v Version) ([]byte, error) { return s.get(ctx, v, MaxGet) }

func (s *Store) get(ctx context.Context, v Version, limit int) ([]byte, error) {
	r, err := s.Open(ctx, v)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("objstore: get %s: %w", v.Key, err)
	}
	if len(b) > limit {
		return nil, fmt.Errorf("objstore: %s is larger than %d bytes; use Open", v.Key, limit)
	}
	return b, nil
}

// Open streams one version.
func (s *Store) Open(ctx context.Context, v Version) (io.ReadCloser, error) {
	if v.VersionID == "" {
		return nil, fmt.Errorf("objstore: open %s: a version is required", v.Key)
	}
	o, err := s.c.GetObject(ctx, s.bucket, v.Key, minio.GetObjectOptions{VersionID: v.VersionID})
	if err != nil {
		return nil, fmt.Errorf("objstore: open %s: %w", v.Key, err)
	}
	if _, err := o.Stat(); err != nil {
		_ = o.Close()
		return nil, fmt.Errorf("objstore: open %s: %w", v.Key, err)
	}
	return o, nil
}

// Digest is the SHA-256 of one version's content, read back from the store
// (design §6.7: an archive is checked after it is written).
func (s *Store) Digest(ctx context.Context, v Version) ([32]byte, error) {
	r, err := s.Open(ctx, v)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = r.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return [32]byte{}, fmt.Errorf("objstore: digest %s: %w", v.Key, err)
	}
	var d [32]byte
	h.Sum(d[:0])
	return d, nil
}

// Delete removes one version. The store refuses while it is under
// retention or a legal hold.
func (s *Store) Delete(ctx context.Context, v Version) error {
	if v.VersionID == "" {
		return fmt.Errorf("objstore: delete %s: a version is required", v.Key)
	}
	if err := s.c.RemoveObject(ctx, s.bucket, v.Key, minio.RemoveObjectOptions{VersionID: v.VersionID}); err != nil {
		return fmt.Errorf("objstore: delete %s: %w", v.Key, err)
	}
	return nil
}

// SetLegalHold places (on) or releases a legal hold on one version
// (AC-29).
func (s *Store) SetLegalHold(ctx context.Context, v Version, on bool) error {
	st := minio.LegalHoldDisabled
	if on {
		st = minio.LegalHoldEnabled
	}
	if err := s.c.PutObjectLegalHold(ctx, s.bucket, v.Key, minio.PutObjectLegalHoldOptions{VersionID: v.VersionID, Status: &st}); err != nil {
		return fmt.Errorf("objstore: legal hold %s: %w", v.Key, err)
	}
	return nil
}

// LegalHold reports whether one version is under a legal hold.
func (s *Store) LegalHold(ctx context.Context, v Version) (bool, error) {
	st, err := s.c.GetObjectLegalHold(ctx, s.bucket, v.Key, minio.GetObjectLegalHoldOptions{VersionID: v.VersionID})
	if err != nil {
		if noLockConfiguration(err) {
			return false, nil
		}
		return false, fmt.Errorf("objstore: legal hold %s: %w", v.Key, err)
	}
	return st != nil && *st == minio.LegalHoldEnabled, nil
}

// RetainedUntil is the compliance retention of one version (zero: none).
func (s *Store) RetainedUntil(ctx context.Context, v Version) (time.Time, error) {
	mode, until, err := s.c.GetObjectRetention(ctx, s.bucket, v.Key, v.VersionID)
	if err != nil {
		if noLockConfiguration(err) {
			return time.Time{}, nil
		}
		return time.Time{}, fmt.Errorf("objstore: retention %s: %w", v.Key, err)
	}
	if mode == nil || until == nil {
		return time.Time{}, nil
	}
	if *mode != minio.Compliance {
		return time.Time{}, fmt.Errorf("objstore: %s is retained in %s mode, not compliance", v.Key, *mode)
	}
	return until.UTC(), nil
}

// noLockConfiguration reports an error that only says the bucket has no
// Object Lock (a versioned, not write-once, bucket such as the report
// store): its versions are neither retained nor held. S3 answers
// NoSuchObjectLockConfiguration or InvalidRequest "Bucket is missing
// Object Lock Configuration" (versitygw, AWS).
func noLockConfiguration(err error) bool {
	var resp minio.ErrorResponse
	if !errors.As(err, &resp) {
		return false
	}
	return resp.Code == "NoSuchObjectLockConfiguration" ||
		resp.Code == "InvalidRequest" && strings.Contains(resp.Message, "Object Lock Configuration")
}

// Object is one listed version.
type Object struct {
	Version
	Size         int64
	LastModified time.Time
	Latest       bool
}

// List returns every version of every object under prefix.
func (s *Store) List(ctx context.Context, prefix string) ([]Object, error) {
	var out []Object
	for o := range s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true, WithVersions: true}) {
		if o.Err != nil {
			return nil, fmt.Errorf("objstore: list %s: %w", prefix, o.Err)
		}
		if o.IsDeleteMarker {
			continue
		}
		out = append(out, Object{Version: Version{Key: o.Key, VersionID: o.VersionID}, Size: o.Size, LastModified: o.LastModified, Latest: o.IsLatest})
	}
	return out, nil
}
