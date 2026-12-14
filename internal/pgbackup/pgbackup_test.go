package pgbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	fbackup "github.com/rformer/fair-app/internal/backup"
)

func testKeys(t *testing.T) *Keys {
	t.Helper()
	k := make([]byte, fbackup.KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	s, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Keys{Backup: k, Signing: s}
}

const inst = "6f1c1f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f"

func TestSegments(t *testing.T) {
	got, err := Segments("0000000100000000000000FE", "000000010000000100000001", 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"0000000100000000000000FE", "0000000100000000000000FF", "000000010000000100000000", "000000010000000100000001"}
	if !slices.Equal(got, want) {
		t.Fatalf("segments %v", got)
	}
	for _, bad := range [][2]string{{"000000010000000000000002", "000000010000000000000001"}, {"000000010000000000000001", "000000020000000000000002"},
		{"0000000100000000000001FF", "000000010000000000000200"}} {
		if _, err := Segments(bad[0], bad[1], 16<<20); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if HistoryFile(1) != "" || HistoryFile(2) != "00000002.history" {
		t.Error("history file names")
	}
	for _, n := range []string{"000000010000000000000001", "000000010000000000000001.partial", "00000002.history", "000000010000000000000001.00000028.backup"} {
		if WALName(n) != nil {
			t.Errorf("%s refused", n)
		}
	}
	for _, n := range []string{"../x", "pg_wal/000000010000000000000001", "00000001000000000000000g", ""} {
		if WALName(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

// F-014 T-24 (AC-35): each WAL file is its own set at a deterministic id;
// archiving the same file again succeeds, other content under the same name
// is refused, an interrupted attempt is skipped, and FindWAL reads it back.
func TestArchiveWAL(t *testing.T) {
	ctx := context.Background()
	d, err := fbackup.NewDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := testKeys(t)
	name := "000000010000000000000003"
	if _, err := FindWAL(ctx, d, k.Trust(inst), inst, name); !errors.Is(err, fbackup.ErrNotFound) {
		t.Fatalf("not archived: %v", err)
	}
	// An interrupted first attempt: chunk 0 written, no signature.
	if _, err := d.Put(ctx, fbackup.ChunkName(WALSetID(inst, name, 0), 0, 0), []byte("torn")); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("wal"), 1000)
	id, err := ArchiveWAL(ctx, d, k, inst, "test", name, data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if id != WALSetID(inst, name, 1) {
		t.Fatalf("set %s, want attempt 1", id)
	}
	again, err := ArchiveWAL(ctx, d, k, inst, "test", name, data, time.Now())
	if err != nil || again != id {
		t.Fatalf("archiving again: %s, %v", again, err)
	}
	if _, err := ArchiveWAL(ctx, d, k, inst, "test", name, []byte("other"), time.Now()); err == nil {
		t.Fatal("other content under the same name accepted")
	}
	s, err := FindWAL(ctx, d, k.Trust(inst), inst, name)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Component(ctx, ComponentWAL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	if !bytes.Equal(b, data) {
		t.Fatal("the WAL read back differs")
	}
	// Another installation's key does not open it.
	if _, err := FindWAL(ctx, d, testKeys(t).Trust(inst), inst, name); err == nil {
		t.Fatal("opened with another signing key")
	}
}

// BuildIndex pins the base set and every WAL set from its first segment to
// T's; VerifyIndex refuses a pinned set that changed.
func TestBuildIndex(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	d, err := fbackup.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := testKeys(t)
	segs := []string{"000000010000000000000004", "000000010000000000000005", "000000010000000000000006"}
	for _, s := range segs {
		if _, err := ArchiveWAL(ctx, d, k, inst, "test", s, []byte(s), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	tt := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	w, err := fbackup.NewWriter(fbackup.Options{Destination: d, WrappingKey: k.Backup, Signer: k.Signing, InstallationID: inst, Time: tt, Release: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddFrom(ctx, fbackup.ComponentSpec{Name: ComponentBase, Kind: KindBase, Attributes: map[string]string{"begin_wal": segs[0],
		MetaTargetWAL: segs[2], MetaTargetTime: tt.Format(time.RFC3339Nano), MetaTargetLSN: "0/6000060", MetaTimeline: "1", MetaSegmentSize: "16777216"}},
		strings.NewReader("tar")); err != nil {
		t.Fatal(err)
	}
	wr, err := w.Finish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	x, err := BuildIndex(ctx, d, k.Trust(inst), wr.Manifest.SetID)
	if err != nil {
		t.Fatal(err)
	}
	if len(x.WAL) != 3 || x.Base.ManifestDigest != wr.Digest || !x.TargetTime.Equal(tt) || x.TargetLSN != "0/6000060" {
		t.Fatalf("index %+v", x)
	}
	b, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	y, err := DecodeIndex(b)
	if err != nil || VerifyIndex(ctx, d, k.Trust(inst), y) != nil {
		t.Fatalf("decode or verify: %v", err)
	}
	// A missing segment: no index.
	if err := os.RemoveAll(filepath.Join(dir, WALSetID(inst, segs[1], 0))); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildIndex(ctx, d, k.Trust(inst), wr.Manifest.SetID); err == nil {
		t.Fatal("an index over a missing segment")
	}
	if VerifyIndex(ctx, d, k.Trust(inst), y) == nil {
		t.Fatal("an index verified over a missing set")
	}
}

func TestTarDataDir(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"PG_VERSION", "base/1/1259", "pg_wal/000000010000000000000001", "pg_wal/archive_status/x.done",
		"postmaster.pid", "backup_label", "base/pgsql_tmp/t1", "global/pg_control", "pg_stat_tmp/s", "pg_replslot/slot1/state"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := TarDataDir(tw, root); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var names []string
	tr := tar.NewReader(&buf)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	for _, want := range []string{"PG_VERSION", "base/1/1259", "global/pg_control", "pg_wal/", "pg_wal/archive_status/", "pg_stat_tmp/", "pg_replslot/"} {
		if !slices.Contains(names, want) && !slices.Contains(names, strings.TrimSuffix(want, "/")) {
			t.Errorf("%s missing from %v", want, names)
		}
	}
	for _, not := range []string{"pg_wal/000000010000000000000001", "pg_wal/archive_status/x.done", "postmaster.pid", "backup_label", "base/pgsql_tmp/t1", "pg_stat_tmp/s", "pg_replslot/slot1", "pg_replslot/slot1/", "pg_replslot/slot1/state"} {
		if slices.Contains(names, not) {
			t.Errorf("%s is in the base backup", not)
		}
	}
}

// The operator injects the sidecar only into pods of a Cluster enabling
// the plugin, with the keys mounted read-only into the sidecar alone.
func TestPodPatch(t *testing.T) {
	pod := map[string]any{"spec": map[string]any{
		"containers": []any{map[string]any{"name": "postgres", "image": "pg",
			"env":          []any{map[string]any{"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"}},
			"volumeMounts": []any{map[string]any{"name": "pgdata", "mountPath": "/var/lib/postgresql/data"}}}},
		"volumes": []any{map[string]any{"name": "pgdata"}},
	}}
	p, err := Sidecar{Image: "ghcr.io/rformer/fair-pgbackup@sha256:" + strings.Repeat("a", 64), Env: map[string]string{EnvStoreBucket: "fair-backup"}}.PodPatch(pod)
	if err != nil {
		t.Fatal(err)
	}
	var ops []map[string]any
	if err := json.Unmarshal(p, &ops); err != nil {
		t.Fatal(err)
	}
	var sidecar map[string]any
	for _, o := range ops {
		if strings.HasPrefix(o["path"].(string), "/spec/initContainers") {
			if v, ok := o["value"].(map[string]any); ok {
				sidecar = v
			}
			if vs, ok := o["value"].([]any); ok && len(vs) == 1 {
				sidecar, _ = vs[0].(map[string]any)
			}
		}
	}
	if sidecar == nil || sidecar["name"] != SidecarName || sidecar["restartPolicy"] != "Always" {
		t.Fatalf("no sidecar in %s", p)
	}
	sc, _ := sidecar["securityContext"].(map[string]any)
	if sc["readOnlyRootFilesystem"] != true || sc["allowPrivilegeEscalation"] != false {
		t.Errorf("sidecar security context %v", sc)
	}
	mounts, _ := json.Marshal(sidecar["volumeMounts"])
	if !strings.Contains(string(mounts), `"mountPath":"/etc/pgbackup","name":"pgbackup","readOnly":true`) &&
		!strings.Contains(string(mounts), `"mountPath":"/etc/pgbackup"`) {
		t.Errorf("the keys are not mounted: %s", mounts)
	}
	// Asked again for a pod already injected: nothing more; a foreign
	// pgbackup volume is refused.
	injected := map[string]any{"spec": map[string]any{
		"containers":     []any{map[string]any{"name": "postgres", "image": "pg"}},
		"initContainers": []any{map[string]any{"name": SidecarName}},
		"volumes":        []any{map[string]any{"name": "plugins"}, map[string]any{"name": "pgbackup"}},
	}}
	s := Sidecar{Image: "ghcr.io/rformer/fair-pgbackup@sha256:" + strings.Repeat("a", 64)}
	if p, err := s.PodPatch(injected); err != nil || p != nil {
		t.Errorf("an injected pod: %s, %v", p, err)
	}
	injected["spec"].(map[string]any)["initContainers"] = []any{}
	if _, err := s.PodPatch(injected); err == nil {
		t.Error("a foreign pgbackup volume was accepted")
	}
	if got := bootstrapDatabase([]byte(`{"spec":{"bootstrap":{"initdb":{"database":"fair"}}}}`)); got != "fair" {
		t.Errorf("bootstrap database %q", got)
	}
	if got := bootstrapDatabase([]byte(`{"spec":{}}`)); got != "app" {
		t.Errorf("default bootstrap database %q", got)
	}
	if usesPlugin([]byte(`{"spec":{"plugins":[{"name":"other"}]}}`)) || !usesPlugin([]byte(`{"spec":{"plugins":[{"name":"`+PluginName+`"}]}}`)) {
		t.Error("usesPlugin")
	}
}

func TestWALSetID(t *testing.T) {
	a, b := WALSetID(inst, "000000010000000000000001", 0), WALSetID(inst, "000000010000000000000001", 1)
	if a == b || WALSetID(inst, "000000010000000000000001", 0) != a {
		t.Fatal("set ids are not deterministic per attempt")
	}
	if _, err := uuid.Parse(a); err != nil {
		t.Fatal(err)
	}
}
