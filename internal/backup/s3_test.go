package backup

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/objstore"
)

// liveS3 is a new bucket on the S3 test server (FAIR_TEST_S3=1 with
// FAIR_TEST_S3_ENDPOINT, _ACCESS_KEY, _SECRET_KEY and _CA_FILE;
// scripts/s3-test-server.sh starts one).
func liveS3(t *testing.T, lock bool) *objstore.Store {
	t.Helper()
	if os.Getenv("FAIR_TEST_S3") != "1" {
		t.Skip("set FAIR_TEST_S3=1 (scripts/s3-test-server.sh) to run the S3 destination tests")
	}
	ca, err := os.ReadFile(os.Getenv("FAIR_TEST_S3_CA_FILE")) // #nosec G304 G703 -- the test server CA
	if err != nil {
		t.Fatal(err)
	}
	st, err := objstore.NewStatic(objstore.Config{Endpoint: os.Getenv("FAIR_TEST_S3_ENDPOINT"), Bucket: fmt.Sprintf("b%d", time.Now().UnixNano())},
		os.Getenv("FAIR_TEST_S3_ACCESS_KEY"), os.Getenv("FAIR_TEST_S3_SECRET_KEY"), ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateBucket(ctx, lock); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestS3Destination(t *testing.T) {
	k := newKeys(t)
	// A versioned bucket without Object Lock takes sets without retention.
	st := liveS3(t, false)
	if _, err := NewS3(ctx, st, S3Options{Prefix: "backups/", Retention: time.Hour}); err == nil {
		t.Fatal("a retention on a bucket without Object Lock was accepted")
	}
	d, err := NewS3(ctx, st, S3Options{Prefix: "backups/"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d.Label(), "s3:"+st.Bucket()+"/backups/") {
		t.Fatal(d.Label())
	}
	data := random(t, 3*chunkSize+5)
	out := writeSet(t, d, k, component{"postgres/base", data})
	for _, ch := range out.Manifest.Components[0].Chunks {
		if ch.Version == "" {
			t.Fatalf("chunk %s has no recorded version", ch.Object)
		}
	}
	s, err := Open(ctx, d, out.Manifest.SetID, k.trust())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readComponent(t, s, "postgres/base"); err != nil || string(got) != string(data) {
		t.Fatalf("read back: %v", err)
	}
	// Objects are written once.
	if _, err := d.Put(ctx, ManifestName(out.Manifest.SetID), []byte("x")); err == nil {
		t.Fatal("a manifest was overwritten")
	}
	// A second version of the manifest (written around the destination)
	// is refused unless the recorded digest picks the set's own.
	if _, err := st.Put(ctx, "backups/"+ManifestName(out.Manifest.SetID), []byte("{}"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(ctx, d, out.Manifest.SetID, k.trust()); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("two manifest versions: %v", err)
	}
	tr := k.trust()
	tr.ManifestDigest = out.Digest
	if _, err := Verify(ctx, d, out.Manifest.SetID, tr); err != nil {
		t.Fatal(err)
	}
	// A new version of a chunk is never read: the manifest names its own.
	ch := out.Manifest.Components[0].Chunks[1]
	if _, err := st.Put(ctx, "backups/"+ch.Object, []byte("replacement"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(ctx, d, out.Manifest.SetID, tr); err != nil {
		t.Fatal(err)
	}

	// With Object Lock, every object of the set is retained.
	locked := liveS3(t, true)
	ld, err := NewS3(ctx, locked, S3Options{Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	lout := writeSet(t, ld, k, component{"configuration", []byte("decisions")})
	c := lout.Manifest.Components[0].Chunks[0]
	until, err := locked.RetainedUntil(ctx, objstore.Version{Key: c.Object, VersionID: c.Version})
	if err != nil || until.Before(time.Now().Add(50*time.Minute)) {
		t.Fatalf("retention %v %v", until, err)
	}
	if err := locked.Delete(ctx, objstore.Version{Key: c.Object, VersionID: c.Version}); err == nil {
		t.Fatal("a locked chunk was deleted")
	}
}
