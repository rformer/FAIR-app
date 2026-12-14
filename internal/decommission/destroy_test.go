package decommission

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/audit/evidence"
	"github.com/rformer/fair-app/internal/audit/evidence/evidencetest"
	"github.com/rformer/fair-app/internal/audit/integrity"
	"github.com/rformer/fair-app/internal/objstore"
	events "github.com/rformer/fair-app/pkg/audit"
)

// --- fakes -----------------------------------------------------------------

// fakeRecords is install.decommission_status and its writers.
type fakeRecords struct {
	mu      sync.Mutex
	state   string
	started *time.Time
	exports []Export
	events  []string
}

func (r *fakeRecords) Status(context.Context) (Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	latest := map[string]Export{}
	for _, x := range r.exports {
		latest[x.Kind] = x
	}
	var xs []Export
	for _, x := range latest {
		xs = append(xs, x)
	}
	return Status{InstallationID: testInstallation, CustomerID: "customer-1", Mode: "self-hosted", State: r.state, RootBU: "root-bu",
		StartedAt: r.started, Exports: xs}, nil
}

func (r *fakeRecords) Start(_ context.Context, reason, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != "decommissioning" {
		t := time.Now().UTC()
		r.state, r.started = "decommissioning", &t
		r.events = append(r.events, "install.decommission_started:"+reason)
	}
	return nil
}

func (r *fakeRecords) Record(_ context.Context, x Export, _ map[string]string, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != "decommissioning" {
		return errors.New("not_decommissioning")
	}
	r.exports = append(r.exports, x)
	r.events = append(r.events, "install.final_export_recorded:"+x.Kind)
	return nil
}

// fakeAudit makes a verifying evidence export of a synthetic trail.
type fakeAudit struct {
	tr    *evidencetest.Trail
	t     testing.TB
	calls int
}

func (a *fakeAudit) Export(_ context.Context, w io.Writer) (string, error) {
	a.calls++
	in := evidence.ExportInput{Manifest: evidence.Manifest{Instance: a.tr.Instance, ExportID: "final", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		RequestedBy: "installer", Reason: "decommissioning", Filter: evidence.Filter{Description: "the whole trail", Data: json.RawMessage(`{}`)},
		BUScope: []string{"root-bu"}}, Checkpoints: a.tr.Checkpoints, Keys: evidence.Keys(a.tr.PublicKeys())}
	for _, rec := range a.tr.Records {
		seg, path := a.tr.Proof(a.t, rec.Seq)
		in.Bodies = append(in.Bodies, rec.Body)
		in.Proofs = append(in.Proofs, evidence.Proof{Seq: rec.Seq, Segment: seg, Path: path})
	}
	return "final", evidence.WriteExport(w, in, a.tr.Keys[1])
}

func (a *fakeAudit) Keys(context.Context) (evidence.Keys, error) {
	return evidence.Keys(a.tr.PublicKeys()), nil
}

// fakeAPI is the gateway's token endpoint, the risk export and the
// reports, for one service account.
func fakeAPI(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	reports := map[string]string{}
	files := map[string][]byte{}
	digest := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	csvZip := func(kind string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create(kind + ".csv")
		_, _ = w.Write([]byte("id,name\n1," + kind + "\n"))
		_ = zw.Close()
		return buf.Bytes()
	}
	authed := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		if r.Header.Get("X-Fair-Reason") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"reason_required"}`))
			return false
		}
		return true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") != "decom" || r.PostForm.Get("client_secret") != "s3cret-value" || r.URL.Query().Has("client_secret") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":600}`))
	})
	mux.HandleFunc("GET /api/v1/risk/export", func(w http.ResponseWriter, r *http.Request) {
		if !authed(w, r) {
			return
		}
		if r.URL.Query().Get("bu") != "root-bu" || r.URL.Query().Get("archived") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b := []byte(`{"format":"fair.risk.v1","scenarios":[]}`)
		w.Header().Set("X-Fair-Digest", "sha256="+digest(b))
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /api/v1/reports", func(w http.ResponseWriter, r *http.Request) {
		if !authed(w, r) {
			return
		}
		var req struct {
			Kind    string   `json:"kind"`
			BU      string   `json:"bu_id"`
			Formats []string `json:"formats"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.Header.Get("Idempotency-Key") == "" || req.BU != "root-bu" || !slices.Equal(req.Formats, []string{"json", "csv"}) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		id := fmt.Sprintf("rep-%d", len(reports)+1)
		reports[id] = req.Kind
		files[id+"/json"] = []byte(`{"format":"fair.report.v1","kind":"` + req.Kind + `"}`)
		files[id+"/csv"] = csvZip(req.Kind)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"` + id + `","state":"running"}`))
	})
	mux.HandleFunc("GET /api/v1/reports/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authed(w, r) {
			return
		}
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "state": "succeeded", "files": []map[string]string{
			{"format": "json", "sha256": digest(files[id+"/json"])}, {"format": "csv", "sha256": digest(files[id+"/csv"])}}})
	})
	mux.HandleFunc("GET /api/v1/reports/{id}/files/{format}", func(w http.ResponseWriter, r *http.Request) {
		if !authed(w, r) {
			return
		}
		mu.Lock()
		b := files[r.PathValue("id")+"/"+r.PathValue("format")]
		mu.Unlock()
		w.Header().Set("X-Fair-Digest", "sha256="+digest(b))
		_, _ = w.Write(b)
	})
	s := httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	return s
}

// fakeStore is one bucket's versions with their locks and holds.
type fakeStore struct {
	objs    []objstore.Object
	until   map[string]time.Time
	hold    map[string]bool
	deleted []string
}

func (s *fakeStore) List(context.Context, string) ([]objstore.Object, error) { return s.objs, nil }
func (s *fakeStore) RetainedUntil(_ context.Context, v objstore.Version) (time.Time, error) {
	return s.until[v.Key+"@"+v.VersionID], nil
}
func (s *fakeStore) LegalHold(_ context.Context, v objstore.Version) (bool, error) {
	return s.hold[v.Key+"@"+v.VersionID], nil
}
func (s *fakeStore) Delete(_ context.Context, v objstore.Version) error {
	if until := s.until[v.Key+"@"+v.VersionID]; until.After(time.Now()) || s.hold[v.Key+"@"+v.VersionID] {
		return errors.New("locked") // the store refuses as S3 Object Lock does
	}
	s.deleted = append(s.deleted, v.Key+"@"+v.VersionID)
	return nil
}

func obj(key, version string) objstore.Object {
	return objstore.Object{Version: objstore.Version{Key: key, VersionID: version}}
}

// fakePlatform records what destroy did, in order.
type fakePlatform struct {
	records   *fakeRecords
	audit     *fakeAudit
	export    *ecdsa.PrivateKey
	backupKey *ecdsa.PrivateKey
	state     audit.FinalState
	finalErr  error
	stores    map[string]*fakeStore
	keys      []KeyEntry
	did       []string
	failAt    string
}

func (p *fakePlatform) step(s string) error {
	p.did = append(p.did, s)
	if p.failAt == s {
		p.failAt = ""
		return errors.New("interrupted at " + s)
	}
	return nil
}

func (p *fakePlatform) Status(ctx context.Context) (Status, error) { return p.records.Status(ctx) }
func (p *fakePlatform) AuditState(context.Context) (audit.FinalState, error) {
	return p.state, nil
}
func (p *fakePlatform) StopWriters(context.Context) error { return p.step("stop") }
func (p *fakePlatform) FinalRun(context.Context) (audit.FinalResult, error) {
	if err := p.step("final_run"); err != nil {
		return audit.FinalResult{}, err
	}
	if p.finalErr != nil {
		return audit.FinalResult{}, p.finalErr
	}
	tr := p.audit.tr
	last := tr.Checkpoints[len(tr.Checkpoints)-1]
	var st integrity.Statement
	if err := json.Unmarshal(last.Statement, &st); err != nil {
		return audit.FinalResult{}, err
	}
	body, err := st.Marshal()
	if err != nil {
		return audit.FinalResult{}, err
	}
	until := time.Now().UTC().AddDate(7, 0, 0).Truncate(time.Second)
	return audit.FinalResult{Last: st, Archives: []audit.FinalArchive{
		{Segment: 1, ObjectKey: "segments/inst-test/1.jsonl.gz", VersionID: "v1", Digest: strings.Repeat("f", 64), Records: 3, DestroyAfter: until},
		{Segment: 2, ObjectKey: "segments/inst-test/2.jsonl.gz", VersionID: "v1", Digest: strings.Repeat("e", 64), Records: 2, DestroyAfter: until, LegalHold: false},
	}, Events: []events.Event{
		{Type: "audit.checkpoint", Time: time.Now().UTC(), Target: "checkpoint:2", Attributes: map[string]string{"segment": "2", "statement": string(body),
			"signature": base64.StdEncoding.EncodeToString(last.Signature)}},
		{Type: "audit.records_archived", Time: time.Now().UTC(), Target: "segment:2", Attributes: map[string]string{"segment": "2"}},
	}}, nil
}
func (p *fakePlatform) CheckpointKeys(context.Context) (evidence.Keys, error) {
	return evidence.Keys(p.audit.tr.PublicKeys()), nil
}
func (p *fakePlatform) BackupKeys(context.Context) ([]Key, error) {
	id, _ := KeyID(&p.backupKey.PublicKey)
	pem, _ := PublicPEM(&p.backupKey.PublicKey)
	return []Key{{Purpose: KeyBackupSigning, KeyID: id, PublicKey: pem}}, nil
}
func (p *fakePlatform) ExportKey(context.Context) (*ecdsa.PrivateKey, error) {
	if slices.Contains(p.did, "destroy:posture-export-key") {
		return nil, errors.New("the export key is destroyed")
	}
	return p.export, nil
}
func (p *fakePlatform) DropDatabase(context.Context) (Item, error) {
	return Item{Kind: ItemDatabase, Name: "the platform's database", Location: "database fair on db.test"}, p.step("drop_database")
}
func (p *fakePlatform) Stores(context.Context) ([]Store, error) {
	var out []Store
	for _, n := range []string{"audit-store", "audit-worm", "report-store", "backup-store"} {
		out = append(out, Store{Name: n, Label: "bucket " + n, Client: p.stores[n]})
	}
	return out, p.step("stores")
}
func (p *fakePlatform) Keys(context.Context) ([]KeyEntry, error) { return p.keys, nil }
func (p *fakePlatform) DestroyKey(_ context.Context, k KeyEntry) error {
	return p.step("destroy:" + k.Name)
}
func (p *fakePlatform) Uninstall(context.Context) error { return p.step("uninstall") }

// --- the setting ------------------------------------------------------------

type world struct {
	dir      string
	records  *fakeRecords
	audit    *fakeAudit
	platform *fakePlatform
	export   *ecdsa.PrivateKey
	api      *API
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{dir: t.TempDir(), records: &fakeRecords{state: "open"}, audit: &fakeAudit{tr: evidencetest.New(t, []int{3, 2}, 0), t: t}, export: newKey(t)}
	srv := fakeAPI(t)
	w.api = &API{Base: srv.URL, HTTP: srv.Client(), ClientID: "decom", Secret: "s3cret-value", Reason: "contract ended", Poll: time.Millisecond}
	past := time.Now().Add(-time.Hour)
	future := time.Now().AddDate(1, 0, 0)
	w.platform = &fakePlatform{records: w.records, audit: w.audit, export: w.export, backupKey: newKey(t),
		stores: map[string]*fakeStore{
			"audit-store": {objs: []objstore.Object{obj("segments/inst-test/1.jsonl.gz", "v1"), obj("segments/inst-test/2.jsonl.gz", "v1"),
				obj("exports/old.zip", "v1"), obj("exports/locked.zip", "v1"), obj("segments/inst-test/0.jsonl.gz", "v0")},
				until: map[string]time.Time{"segments/inst-test/1.jsonl.gz@v1": future, "segments/inst-test/2.jsonl.gz@v1": future,
					"exports/old.zip@v1": past, "exports/locked.zip@v1": future}},
			"audit-worm": {objs: []objstore.Object{obj("checkpoints/1.json", "v1"), obj("checkpoints/2.json", "v1")},
				until: map[string]time.Time{"checkpoints/1.json@v1": future}, hold: map[string]bool{"checkpoints/2.json@v1": true}},
			"report-store": {objs: []objstore.Object{obj("reports/a.pdf", "v1"), obj("reports/a.pdf", "v2")}},
			"backup-store": {objs: []objstore.Object{obj("backups/set-1/manifest.json", "v1")}},
		},
		keys: []KeyEntry{{Name: "service-keys", Location: "secret fair-platform/fair-audit-checkpoint"}, {Name: "posture-export-key",
			Location: "secret fair-platform/posture-export-key", Export: true}, {Name: "backup-signing", Location: "secret fair-platform/fair-backup-signing"}}}
	return w
}

func (w *world) takeExports(t *testing.T) []Export {
	t.Helper()
	xs, err := TakeExports(t.Context(), ExportEnv{Dir: w.dir, Operator: "Robin Admin", Reason: "contract ended", Records: w.records, API: w.api, Audit: w.audit})
	if err != nil {
		t.Fatal(err)
	}
	return xs
}

func (w *world) destroy(t *testing.T, inst, confirm string) (*File, error) {
	t.Helper()
	return Destroy(t.Context(), DestroyEnv{Dir: w.dir, Installation: inst, Confirm: confirm, Operator: "Robin Admin", Release: "1.4.0", Platform: w.platform})
}

// TestTakeExports (AC-48): decommission export starts decommissioning
// (recorded), takes the whole-root risk export, the three reports as JSON
// and CSV through the service account, and the whole trail's evidence
// export, verifies each and records its digest; a second run keeps what
// still verifies and retakes what does not.
func TestTakeExports(t *testing.T) {
	w := newWorld(t)
	xs := w.takeExports(t)
	if len(xs) != len(RequiredExports) || w.records.state != "decommissioning" || len(w.records.exports) != len(RequiredExports) {
		t.Fatalf("exports %d, state %s, recorded %d", len(xs), w.records.state, len(w.records.exports))
	}
	if w.records.events[0] != "install.decommission_started:contract ended" {
		t.Errorf("events: %v", w.records.events)
	}
	for _, x := range xs {
		fi, err := os.Stat(filepath.Join(w.dir, x.File))
		if err != nil || fi.Size() != x.Size {
			t.Fatalf("%s: %v", x.Kind, err)
		}
		if err := VerifyFile(w.dir, x, evidence.Keys(w.audit.tr.PublicKeys())); err != nil {
			t.Error(err)
		}
	}
	// The secret never reaches the files or the records.
	for _, x := range xs {
		b, _ := os.ReadFile(filepath.Join(w.dir, x.File))
		if bytes.Contains(b, []byte("s3cret-value")) {
			t.Errorf("%s holds the client secret", x.File)
		}
	}
	// A second run keeps them; an altered file is retaken.
	if err := os.WriteFile(filepath.Join(w.dir, FileOf(ExportRisk)), []byte(`{"format":"fair.risk.v1","x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(w.records.exports)
	w.takeExports(t)
	if len(w.records.exports) != before+1 || w.records.exports[before].Kind != ExportRisk || w.audit.calls != 1 {
		t.Errorf("the second run recorded %d exports (want only the retaken risk export) and exported the trail %d times", len(w.records.exports)-before, w.audit.calls)
	}
	// A refused service account fails before anything is recorded.
	w2 := newWorld(t)
	w2.api.Secret = "wrong"
	if _, err := TakeExports(t.Context(), ExportEnv{Dir: w2.dir, Operator: "x", Reason: "r", Records: w2.records, API: w2.api, Audit: w2.audit}); err == nil || len(w2.records.exports) != 0 {
		t.Errorf("a refused service account: %v", err)
	}
}

// TestSTRIDEF014Decommission (design §7, "T, R: uninstall or
// decommissioning destroys retained evidence"; AC-49, AC-50): destroy is
// refused without the confirmation naming the recorded installation twice,
// before decommissioning, without every final export recorded and
// verifying (a missing, altered or unpinned audit bundle), under a legal
// hold, and when records would be left only in the database; nothing is
// destroyed by a refused run. A run that goes through destroys the
// database, the unprotected store versions and the keys, the export key
// last after it signed the record, keeps (and lists, until when) every
// locked or held version and every audit archive, keeps the public keys,
// and resumes after an interruption without repeating a step.
func TestSTRIDEF014Decommission(t *testing.T) {
	refused := func(t *testing.T, w *world, inst, confirm string, want error, contains string) {
		t.Helper()
		_, err := w.destroy(t, inst, confirm)
		if err == nil || (want != nil && !errors.Is(err, want)) || (contains != "" && !strings.Contains(err.Error(), contains)) {
			t.Fatalf("want %v %q, got %v", want, contains, err)
		}
		for _, s := range w.platform.did {
			if s != "stop" && s != "final_run" {
				t.Fatalf("a refused run destroyed something: %v", w.platform.did)
			}
		}
	}
	t.Run("confirmation", func(t *testing.T) {
		w := newWorld(t)
		w.takeExports(t)
		refused(t, w, testInstallation, "", ErrConfirmation, "")
		refused(t, w, testInstallation, strings.ToUpper(testInstallation), ErrConfirmation, "")
		other := "00000000-0000-4000-8000-000000000000"
		refused(t, w, other, other, ErrConfirmation, "belongs to installation")
	})
	t.Run("not decommissioning", func(t *testing.T) {
		w := newWorld(t)
		refused(t, w, testInstallation, testInstallation, ErrNotDecommissioning, "")
	})
	t.Run("no final export", func(t *testing.T) {
		w := newWorld(t)
		_ = w.records.Start(t.Context(), "r", "x")
		refused(t, w, testInstallation, testInstallation, ErrNoFinalExport, "")
		w.takeExports(t)
		// The audit bundle altered after it was recorded.
		p := filepath.Join(w.dir, FileOf(ExportAudit))
		b, _ := os.ReadFile(p) // #nosec G304 -- a test file in t.TempDir()
		b[len(b)/2] ^= 0xff
		_ = os.WriteFile(p, b, 0o600) // #nosec G703 -- a test file in t.TempDir()
		refused(t, w, testInstallation, testInstallation, ErrExportNotVerified, "audit")
	})
	t.Run("audit bundle not pinned", func(t *testing.T) {
		w := newWorld(t)
		w.takeExports(t)
		// The trail's keys are another trail's: the bundle is not verified
		// against the installation's checkpoint keys.
		w.platform.audit = &fakeAudit{tr: evidencetest.New(t, []int{1}, 0), t: t}
		refused(t, w, testInstallation, testInstallation, ErrExportNotVerified, "")
	})
	t.Run("legal hold", func(t *testing.T) {
		w := newWorld(t)
		w.takeExports(t)
		w.platform.state.Holds = 1
		refused(t, w, testInstallation, testInstallation, audit.ErrLegalHold, "")
	})
	t.Run("records within retention left only in the database", func(t *testing.T) {
		w := newWorld(t)
		w.takeExports(t)
		w.platform.finalErr = fmt.Errorf("%w: 3 records", audit.ErrRecordsOnline)
		refused(t, w, testInstallation, testInstallation, audit.ErrRecordsOnline, "")
	})
	t.Run("destroys, keeps what retention protects, keys last", func(t *testing.T) {
		w := newWorld(t)
		w.takeExports(t)
		w.platform.failAt = "stores"
		if _, err := w.destroy(t, testInstallation, testInstallation); err == nil {
			t.Fatal("the interruption was not reported")
		}
		f, err := w.destroy(t, testInstallation, testInstallation)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"stop", "final_run", "drop_database", "stores", "stores", "destroy:service-keys", "destroy:backup-signing",
			"destroy:posture-export-key", "uninstall"}
		if !slices.Equal(w.platform.did, want) {
			t.Fatalf("steps %v, want %v", w.platform.did, want)
		}
		as, ws, rs, bs := w.platform.stores["audit-store"], w.platform.stores["audit-worm"], w.platform.stores["report-store"], w.platform.stores["backup-store"]
		if !slices.Equal(as.deleted, []string{"exports/old.zip@v1"}) || len(ws.deleted) != 0 || len(rs.deleted) != 2 || len(bs.deleted) != 1 {
			t.Fatalf("deleted: audit %v worm %v report %v backup %v", as.deleted, ws.deleted, rs.deleted, bs.deleted)
		}
		// The record: verifies, lists what is kept and until when, the
		// exports and the public keys.
		raw, err := os.ReadFile(filepath.Join(w.dir, RecordFile))
		if err != nil {
			t.Fatal(err)
		}
		v, err := Verify(raw, &w.export.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		r := v.Record
		if r.InstallationID != testInstallation || len(r.FinalExports) != len(RequiredExports) || f.KeyID != v.KeyID {
			t.Fatalf("record: %+v", r)
		}
		kept := map[string]Item{}
		for _, it := range r.Kept {
			kept[it.Name] = it
		}
		for _, name := range []string{"exports/locked.zip version v1", "checkpoints/1.json version v1", "checkpoints/2.json version v1",
			"segments/inst-test/0.jsonl.gz version v0"} {
			if _, ok := kept[name]; !ok {
				t.Errorf("%s is not listed as kept: %v", name, r.Kept)
			}
		}
		if !kept["checkpoints/2.json version v1"].LegalHold || kept["exports/locked.zip version v1"].Until == nil {
			t.Error("a kept version lacks its hold or its date")
		}
		archives := 0
		for _, it := range r.Kept {
			if it.Kind == ItemAuditArchive && it.Until != nil {
				archives++
			}
		}
		if archives != 2 || r.Trail.Archives != 2 || r.Trail.LastSegment != 2 || len(r.Trail.FinalEvents) != 2 {
			t.Errorf("trail: %+v, archives kept %d", r.Trail, archives)
		}
		for _, ev := range r.Trail.FinalEvents {
			if ev.Attributes["statement"] != "" || ev.Attributes["signature"] != "" {
				t.Error("a final event repeats the checkpoint")
			}
		}
		purposes := map[string]bool{}
		for _, k := range r.PublicKeys {
			purposes[k.Purpose] = true
			if _, err := os.Stat(filepath.Join(w.dir, KeysDir, k.Purpose+"-"+k.KeyID[:16]+".pem")); err != nil {
				t.Errorf("the %s public key is not kept in %s", k.Purpose, KeysDir)
			}
		}
		if !purposes[KeyCheckpoint] || !purposes[KeyExport] || !purposes[KeyBackupSigning] {
			t.Errorf("public keys: %v", purposes)
		}
		var db, exportKey bool
		for _, it := range r.Destroyed {
			db = db || it.Kind == ItemDatabase
			exportKey = exportKey || (it.Kind == ItemKey && it.Name == "posture-export-key")
		}
		if !db || !exportKey {
			t.Errorf("destroyed: %v", r.Destroyed)
		}
		// Done: a further run changes nothing.
		n := len(w.platform.did)
		if _, err := w.destroy(t, testInstallation, testInstallation); err != nil || len(w.platform.did) != n {
			t.Errorf("a finished destroy ran again: %v %v", err, w.platform.did[n:])
		}
		// Another installation's identifiers are refused against this
		// directory.
		other := "00000000-0000-4000-8000-000000000000"
		if _, err := w.destroy(t, other, other); !errors.Is(err, ErrConfirmation) {
			t.Errorf("another installation against this directory: %v", err)
		}
	})
}
