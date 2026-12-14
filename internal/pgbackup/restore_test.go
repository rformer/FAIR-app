package pgbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	fbackup "github.com/rformer/fair-app/internal/backup"
)

const (
	baseSet   = "0b6f4c1e-2a3b-4c5d-8e6f-7a8b9c0d1e2f"
	restoreID = "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d"
)

func recoveryCluster(params map[string]string) []byte {
	b, _ := json.Marshal(map[string]any{"spec": map[string]any{
		"bootstrap":        map[string]any{"recovery": map[string]any{"source": "fair-backup"}},
		"externalClusters": []any{map[string]any{"name": "fair-backup", "plugin": map[string]any{"name": PluginName, "parameters": params}}},
	}})
	return b
}

// F-014 T-26: a restored Cluster's recovery source is read only when it is
// this plugin's with well-formed parameters.
func TestRecoveryParams(t *testing.T) {
	good := map[string]string{ParamInstallationID: inst, ParamBaseSetID: baseSet, ParamBaseDigest: strings.Repeat("ab", 32), ParamRestoreID: restoreID}
	p, ok := RecoveryParams(recoveryCluster(good))
	if !ok || p.InstallationID != inst || p.BaseSetID != baseSet || p.RestoreID != restoreID {
		t.Fatalf("%+v %v", p, ok)
	}
	for name, mod := range map[string]func(m map[string]string){
		"no restore":      func(m map[string]string) { delete(m, ParamRestoreID) },
		"a short digest":  func(m map[string]string) { m[ParamBaseDigest] = "ab" },
		"a path as a set": func(m map[string]string) { m[ParamBaseSetID] = "../x" },
	} {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		mod(m)
		if _, ok := RecoveryParams(recoveryCluster(m)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := RecoveryParams([]byte(`{"spec":{"bootstrap":{"initdb":{}}}}`)); ok {
		t.Error("an initdb Cluster has recovery parameters")
	}
	other := bytes.Replace(recoveryCluster(good), []byte(PluginName), []byte("barman-cloud.cloudnative-pg.io"), 1)
	if _, ok := RecoveryParams(other); ok {
		t.Error("another plugin's recovery accepted")
	}
}

// The recovery Job gets the sidecar like the instance pods, into its
// full-recovery container's pod.
func TestJobPatch(t *testing.T) {
	job := map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
		"containers": []any{map[string]any{"name": RecoveryJobRole, "image": "pg",
			"env":          []any{map[string]any{"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"}},
			"volumeMounts": []any{map[string]any{"name": "pgdata", "mountPath": "/var/lib/postgresql/data"}}}},
		"volumes": []any{map[string]any{"name": "pgdata"}},
	}}}}
	p, err := Sidecar{Image: "ghcr.io/rformer/fair-pgbackup@sha256:" + strings.Repeat("a", 64)}.JobPatch(job)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p), `"/spec/template/spec/`) || !strings.Contains(string(p), SidecarName) {
		t.Fatalf("patch %s", p)
	}
	if jobRole(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"cnpg.io/jobRole": RecoveryJobRole}}}}}) != RecoveryJobRole {
		t.Error("jobRole")
	}
}

func tarOf(t *testing.T, entries ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range entries {
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(h.Name))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(h.Name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func reg(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }

// A base backup is extracted only into a missing, empty or interrupted
// directory, confined to it, with PostgreSQL's modes and the excluded
// directories created empty; backup_label is required.
func TestExtractDataDir(t *testing.T) {
	good := tarOf(t, &tar.Header{Name: "base/", Typeflag: tar.TypeDir, Mode: 0o755}, reg("PG_VERSION"), reg("base/1/1259"), reg("global/pg_control"),
		reg("backup_label"), reg("tablespace_map"))
	dir := filepath.Join(t.TempDir(), "pgdata")
	n, err := ExtractDataDir(bytes.NewReader(good), dir)
	if err != nil || n != 6 {
		t.Fatalf("extract: %d %v", n, err)
	}
	for _, f := range []string{"PG_VERSION", "base/1/1259", "backup_label"} {
		fi, err := os.Stat(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %04o", f, fi.Mode().Perm())
		}
	}
	for d := range excludedContents {
		if fi, err := os.Stat(filepath.Join(dir, d)); err != nil || !fi.IsDir() {
			t.Errorf("%s not created: %v", d, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, restoringMarker)); err == nil {
		t.Error("the marker is left")
	}
	// The directory holds a database now: refused.
	if _, err := ExtractDataDir(bytes.NewReader(good), dir); err == nil {
		t.Error("extracted over a data directory")
	}
	for name, b := range map[string][]byte{
		"an escape":       tarOf(t, reg("../evil"), reg("backup_label")),
		"an absolute":     tarOf(t, reg("/etc/evil"), reg("backup_label")),
		"no backup_label": tarOf(t, reg("PG_VERSION")),
		"a device":        tarOf(t, &tar.Header{Name: "dev", Typeflag: tar.TypeChar}, reg("backup_label")),
	} {
		if _, err := ExtractDataDir(bytes.NewReader(b), filepath.Join(t.TempDir(), "pgdata")); err == nil {
			t.Errorf("%s: extracted", name)
		}
	}
	if runtime.GOOS != "windows" {
		// Writing through a link the archive made is refused.
		b := tarOf(t, &tar.Header{Name: "pg_tblspc/16384", Typeflag: tar.TypeSymlink, Linkname: t.TempDir()}, reg("pg_tblspc/16384/evil"), reg("backup_label"))
		if _, err := ExtractDataDir(bytes.NewReader(b), filepath.Join(t.TempDir(), "pgdata")); err == nil {
			t.Error("wrote through a symbolic link")
		}
	}
	if _, err := ExtractDataDir(bytes.NewReader(good), "relative"); err == nil {
		t.Error("a relative directory")
	}
}

// StageBase writes the base backup under the new keys as a set the
// restore's recovery opens by its digest.
func TestStageBase(t *testing.T) {
	ctx := context.Background()
	d, err := fbackup.NewDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := testKeys(t)
	body := tarOf(t, reg("PG_VERSION"), reg("backup_label"))
	id, digest, err := StageBase(ctx, d, k, inst, "v1", map[string]string{"start_lsn": "0/2000028"}, bytes.NewReader(body), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tr := k.Trust(inst)
	tr.ManifestDigest = digest
	s, err := fbackup.Open(ctx, d, id, tr)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Component(ctx, ComponentBase)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if !bytes.Equal(got, body) {
		t.Error("the staged base differs")
	}
	tr.ManifestDigest = strings.Repeat("0", 64)
	if _, err := fbackup.Open(ctx, d, id, tr); err == nil {
		t.Error("opened under another digest")
	}
}
