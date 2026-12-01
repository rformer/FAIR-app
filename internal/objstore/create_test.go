package objstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestNewStaticRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		cfg    Config
		ak, sk string
		ca     []byte
	}{
		"scheme":    {Config{Endpoint: "https://s3:443", Bucket: "b"}, "a", "s", nil},
		"no bucket": {Config{Endpoint: "s3:443"}, "a", "s", nil},
		"no keys":   {Config{Endpoint: "s3:443", Bucket: "b"}, "", "s", nil},
		"plaintext": {Config{Endpoint: "s3:443", Bucket: "b", Plaintext: true, Env: "development"}, "a", "s", nil},
		"bad CA":    {Config{Endpoint: "s3:443", Bucket: "b"}, "a", "s", []byte("not a certificate")},
	} {
		if _, err := NewStatic(c.cfg, c.ak, c.sk, c.ca); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewStatic(Config{Endpoint: "s3:443", Bucket: "b"}, "a", "s", nil); err != nil {
		t.Fatal(err)
	}
}

// TestContractCreateBucket (F-014 T-18b; ADR-020): CreateBucket makes a
// write-once bucket that CheckBucket accepts and a versioned one that
// CheckVersioned accepts, is idempotent, and refuses to treat a plain
// bucket as write-once.
func TestContractCreateBucket(t *testing.T) {
	if os.Getenv("FAIR_TEST_S3") != "1" {
		t.Skip("set FAIR_TEST_S3=1 (scripts/s3-test-server.sh) to run the object storage contract tests")
	}
	ep, ak, sk := os.Getenv("FAIR_TEST_S3_ENDPOINT"), os.Getenv("FAIR_TEST_S3_ACCESS_KEY"), os.Getenv("FAIR_TEST_S3_SECRET_KEY")
	ca, err := os.ReadFile(os.Getenv("FAIR_TEST_S3_CA_FILE")) // #nosec G304 G703 -- the test server CA
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	store := func(bucket string) *Store {
		s, err := NewStatic(Config{Endpoint: ep, Bucket: bucket}, ak, sk, ca)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	n := time.Now().UnixNano()
	worm := store(fmt.Sprintf("cw%d", n))
	for i := 0; i < 2; i++ {
		if err := worm.CreateBucket(ctx, true); err != nil {
			t.Fatalf("write-once, call %d: %v", i+1, err)
		}
	}
	if err := worm.CheckBucket(ctx); err != nil {
		t.Fatal(err)
	}
	ver := store(fmt.Sprintf("cv%d", n))
	for i := 0; i < 2; i++ {
		if err := ver.CreateBucket(ctx, false); err != nil {
			t.Fatalf("versioned, call %d: %v", i+1, err)
		}
	}
	if err := ver.CheckVersioned(ctx); err != nil {
		t.Fatal(err)
	}
	// A versioned bucket without Object Lock never becomes the audit store.
	if err := ver.CreateBucket(ctx, true); !errors.Is(err, ErrNotWORM) {
		t.Fatalf("a plain bucket accepted as write-once: %v", err)
	}
}
