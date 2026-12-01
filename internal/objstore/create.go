package objstore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// NewStatic is New for the installer (F-014 T-18b; design §3.6), which
// holds a store's keys in memory (generated, or read from the key store)
// and the store's CA as PEM: TLS 1.2 or later always, no plaintext, no web
// identity. Services use New (credentials from files).
func NewStatic(cfg Config, accessKey, secretKey string, caPEM []byte) (*Store, error) {
	var errs []error
	if cfg.Endpoint == "" || strings.Contains(cfg.Endpoint, "://") {
		errs = append(errs, fmt.Errorf("%w: the endpoint is host:port without a scheme, got %q", ErrConfig, cfg.Endpoint))
	} else if _, _, err := net.SplitHostPort(cfg.Endpoint); err != nil {
		errs = append(errs, fmt.Errorf("%w: endpoint %q: %w", ErrConfig, cfg.Endpoint, err))
	}
	if cfg.Bucket == "" {
		errs = append(errs, fmt.Errorf("%w: a bucket is required", ErrConfig))
	}
	if accessKey == "" || secretKey == "" {
		errs = append(errs, fmt.Errorf("%w: the keys are required", ErrConfig))
	}
	if cfg.Plaintext || cfg.WebIdentity {
		errs = append(errs, fmt.Errorf("%w: static keys over TLS only", ErrConfig))
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		tlsConf.RootCAs = x509.NewCertPool()
		if !tlsConf.RootCAs.AppendCertsFromPEM(caPEM) {
			errs = append(errs, fmt.Errorf("%w: the CA holds no certificate", ErrConfig))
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
	tr.Proxy = nil
	tr.TLSClientConfig = tlsConf
	c, err := minio.New(cfg.Endpoint, &minio.Options{Creds: credentials.NewStaticV4(accessKey, secretKey, ""), Secure: true, Region: region, Transport: tr})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return &Store{c: c, bucket: cfg.Bucket}, nil
}

// CreateBucket creates the bucket where it does not exist (F-014 T-18b;
// design §3.6, ADR-020): with lock, versioning and Object Lock (the audit
// store and the WORM copy, compliance-mode writes, CheckBucket); without,
// versioning only (the report store, CheckVersioned). An existing bucket
// is never changed but versioning switched on where lock is false; it must
// then pass the same check, so a bucket without Object Lock is refused for
// the audit store (Object Lock cannot be added afterwards). It is
// idempotent: a second call checks and returns.
func (s *Store) CreateBucket(ctx context.Context, lock bool) error {
	ok, err := s.c.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("objstore: bucket %s: %w", s.bucket, err)
	}
	if !ok {
		if err := s.c.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{ObjectLocking: lock}); err != nil {
			return fmt.Errorf("objstore: creating bucket %s: %w", s.bucket, err)
		}
	}
	if lock {
		return s.CheckBucket(ctx)
	}
	if v, err := s.c.GetBucketVersioning(ctx, s.bucket); err != nil || !v.Enabled() {
		if err := s.c.EnableVersioning(ctx, s.bucket); err != nil {
			return fmt.Errorf("objstore: versioning bucket %s: %w", s.bucket, err)
		}
	}
	return s.CheckVersioned(ctx)
}
