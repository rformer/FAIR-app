package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/migrate"
)

func TestCompareVersions(t *testing.T) {
	order := []string{"v0.0.0-test", "v0.0.0", "v0.0.1", "v0.1.0-rc.1", "v0.1.0-rc.2", "v0.1.0-rc.10", "v0.1.0", "v0.1.1", "v0.2.0", "v1.0.0", "v1.10.0"}
	for i, x := range order {
		for j, y := range order {
			a, _ := ParseVersion(x)
			b, _ := ParseVersion(y)
			got := Compare(a, b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if (got < 0) != (want < 0) || (got > 0) != (want > 0) {
				t.Errorf("Compare(%s, %s) = %d, want %d", x, y, got, want)
			}
		}
	}
	for _, bad := range []string{"1.0.0", "v1.0", "v1.0.0+build", "v01x.0.0", ""} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
	}
}

// F-014-AC-29: the window (each of the two previous minor lines' listed
// releases, earlier patches of the same minor), the release to upgrade to
// first, and no downgrade.
func TestCheckWindow(t *testing.T) {
	window := []string{"v1.1.0", "v1.1.3", "v1.2.0", "v1.2.1"}
	for _, c := range []struct {
		from, to, reason, first string
	}{
		{"v1.2.1", "v1.3.0", "", ""},
		{"v1.1.0", "v1.3.0", "", ""},
		{"v1.3.0", "v1.3.2", "", ""}, // earlier patch of the same minor
		{"v1.3.0-rc.1", "v1.3.0", "", ""},
		{"v1.3.0", "v1.3.0", "", ""},
		{"v1.0.4", "v1.3.0", ReasonUnsupported, "v1.1.0"},
		{"v1.1.1", "v1.3.0", ReasonUnsupported, "v1.1.0"}, // not listed
		{"v1.3.1", "v1.3.0", ReasonDowngrade, ""},
		{"v2.0.0", "v1.3.0", ReasonDowngrade, ""},
	} {
		err := CheckWindow(c.from, c.to, window)
		r, ok := AsRefusal(err)
		switch {
		case c.reason == "" && err != nil:
			t.Errorf("%s to %s: %v", c.from, c.to, err)
		case c.reason != "" && (!ok || r.Reason != c.reason || r.UpgradeFirst != c.first):
			t.Errorf("%s to %s: %v, want %s (first %q)", c.from, c.to, err, c.reason, c.first)
		case ok && c.first != "" && !strings.Contains(err.Error(), "upgrade to "+c.first+" first"):
			t.Errorf("%s to %s: the message does not name %s: %v", c.from, c.to, c.first, err)
		}
	}
}

// F-014-AC-30, OQ8: the minor line's first release date against
// updates_until.
func TestCheckEntitlement(t *testing.T) {
	if err := CheckEntitlement("v1.3.0", "2027-01-15", "2027-01-15"); err != nil {
		t.Error(err)
	}
	if err := CheckEntitlement("v1.3.4", "2026-06-01", "2027-01-15"); err != nil {
		t.Error(err)
	}
	for _, c := range [][2]string{{"2027-01-16", "2027-01-15"}, {"not a date", "2027-01-15"}, {"2027-01-01", "2027-02-30"}} {
		if r, ok := AsRefusal(CheckEntitlement("v1.3.0", c[0], c[1])); !ok || r.Reason != ReasonEntitlement {
			t.Errorf("%v: %v", c, r)
		}
	}
	if r, ok := AsRefusal(CheckEntitlement("v1.3.0", "2027-01-01", "")); !ok || r.Reason != ReasonNoLicense {
		t.Errorf("no licence: %v", r)
	}
}

func TestFreshBackup(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	at := func(h int) *time.Time { x := now.Add(-time.Duration(h) * time.Hour); return &x }
	sets := []Backup{
		{SetID: "old", Purpose: "data", State: "verified", FinishedAt: at(25)},
		{SetID: "keys", Purpose: "keys", State: "verified", FinishedAt: at(1)},
		{SetID: "failed", Purpose: "data", State: "failed", FinishedAt: at(1)},
		{SetID: "running", Purpose: "data", State: "running"},
	}
	if b := FreshBackup(sets, now); b != nil {
		t.Fatalf("fresh: %v", b.SetID)
	}
	sets = append(sets, Backup{SetID: "ok", Purpose: "data", State: "verified", FinishedAt: at(23)},
		Backup{SetID: "newer", Purpose: "data", State: "verified", FinishedAt: at(2)})
	if b := FreshBackup(sets, now); b == nil || b.SetID != "newer" {
		t.Fatalf("fresh: %v", b)
	}
}

func TestConsentAction(t *testing.T) {
	const cur, old = "aa", "bb"
	for _, c := range []struct {
		c      Consent
		d      ScannerDecision
		want   string
		refuse bool
	}{
		{Consent{"granted", cur}, ScannerDecision{"grant", cur}, ConsentKeep, false},
		{Consent{"granted", old}, ScannerDecision{"grant", cur}, ConsentGrant, false},
		{Consent{"granted", old}, ScannerDecision{"grant", old}, "", true},
		{Consent{"granted", old}, ScannerDecision{"decline", ""}, ConsentRevoke, false},
		{Consent{"declined", old}, ScannerDecision{"decline", ""}, ConsentKeep, false},
		{Consent{"declined", old}, ScannerDecision{"grant", cur}, ConsentRequest, false},
		{Consent{"revoked", old}, ScannerDecision{"grant", old}, "", true},
		{Consent{"requested", cur}, ScannerDecision{"grant", cur}, ConsentKeep, false},
	} {
		got, err := ConsentAction(c.c, c.d, cur)
		if r, ok := AsRefusal(err); c.refuse != ok || (ok && r.Reason != ReasonConsent) || got != c.want {
			t.Errorf("%+v %+v: %q %v", c.c, c.d, got, err)
		}
	}
}

func TestCrossedNotes(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"v1.1.0", "v1.2.0", "v1.2.1", "v1.3.0", "v1.4.0"} {
		if err := os.WriteFile(filepath.Join(dir, v+".md"), []byte("# "+v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "README.txt"), []byte("x"), 0o600)
	n, err := CrossedNotes(dir, "v1.1.0", "v1.3.0")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range n {
		got = append(got, x.Release)
	}
	if !slices.Equal(got, []string{"v1.2.0", "v1.2.1", "v1.3.0"}) || n[2].Text != "# v1.3.0\n" {
		t.Fatalf("%v", got)
	}
	if _, err := CrossedNotes(dir, "v1.1.0", "v1.3.5"); err == nil {
		t.Fatal("no notes of the target accepted")
	}
}

// --- fakes for the order and the refusals ------------------------------------

type fakeDB struct {
	st       Status
	until    string
	backups  []Backup
	expired  []ExpiredException
	consent  Consent
	plan     migrate.Plan
	failStep string // Migrate fails when "migrate"
	calls    []string
	state    string
	finished string
}

func (f *fakeDB) Status(context.Context) (Status, error)       { return f.st, nil }
func (f *fakeDB) UpdatesUntil(context.Context) (string, error) { return f.until, nil }
func (f *fakeDB) Backups(context.Context) ([]Backup, error)    { return f.backups, nil }
func (f *fakeDB) Consent(context.Context) (Consent, error)     { return f.consent, nil }
func (f *fakeDB) Plan(context.Context) (migrate.Plan, error)   { return f.plan, nil }
func (f *fakeDB) record(s string)                              { f.calls = append(f.calls, s) }
func (f *fakeDB) ExpiredExceptions(context.Context) ([]ExpiredException, error) {
	return f.expired, nil
}
func (f *fakeDB) Begin(_ context.Context, to Release, from, _ string) (string, error) {
	f.record("begin " + from + ">" + to.Release)
	return "rel-1", nil
}
func (f *fakeDB) PauseWrites(context.Context, string) error {
	f.record("pause")
	f.state = "upgrading"
	return nil
}
func (f *fakeDB) ResumeWrites(context.Context, string) error {
	f.record("resume")
	f.state = "open"
	return nil
}
func (f *fakeDB) Migrate(context.Context) (migrate.Result, error) {
	f.record("migrate")
	if f.failStep == StepMigrate {
		return migrate.Result{}, errors.New("migration 0200 failed")
	}
	return migrate.Result{Applied: []string{"0200_x"}}, nil
}
func (f *fakeDB) RecordConsent(_ context.Context, action, _ string) error {
	f.record("consent " + action)
	return nil
}
func (f *fakeDB) Finish(_ context.Context, _, outcome, step, _ string) error {
	f.record("finish " + outcome + " " + step)
	f.finished, f.state = outcome, "open"
	return nil
}

type fakePlatform struct {
	db        *fakeDB
	failChart bool
}

func (p *fakePlatform) KeepPrevious(context.Context) error { p.db.record("keep-previous"); return nil }
func (p *fakePlatform) TakeBackup(context.Context) (string, error) {
	p.db.record("backup")
	return "set-new", nil
}
func (p *fakePlatform) Keys(context.Context) error      { p.db.record("keys"); return nil }
func (p *fakePlatform) Roles(context.Context) error     { p.db.record("roles"); return nil }
func (p *fakePlatform) Provision(context.Context) error { p.db.record("provision"); return nil }
func (p *fakePlatform) Chart(context.Context) error {
	p.db.record("chart")
	if p.failChart {
		return errors.New("helm upgrade: timed out")
	}
	return nil
}

func installed(running string) *fakeDB {
	now := time.Now()
	f := &fakeDB{until: "2028-01-01", consent: Consent{State: "declined"}, state: "open",
		backups: []Backup{{SetID: "set-1", Purpose: "data", State: "verified", FinishedAt: &now}}}
	f.st.Installation = &struct {
		InstallationID string `json:"installation_id"`
		Mode           string `json:"mode"`
		State          string `json:"state"`
	}{"i", "self-hosted", "open"}
	f.st.Running = &struct {
		ID             string `json:"id"`
		Release        string `json:"release"`
		Kind           string `json:"kind"`
		ManifestDigest string `json:"manifest_digest"`
	}{"r0", running, "install", "00"}
	return f
}

func target(t *testing.T, release string, from ...string) Options {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, release+".md"), []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{Target: Target{Release: Release{Release: release, ManifestDigest: "11"}, UpgradeFrom: from, MinorFirstReleased: "2027-01-01",
		NotesDir: dir}, Operator: "Op", TakeBackup: true, Scanner: ScannerDecision{Access: "decline"}, CurrentDigest: "cc"}
}

// F-014 T-28, design §7 "T, D: an upgrade from an unsupported release, a
// downgrade or a failed migration loses data": every refusal (unsupported
// source, downgrade, lapsed entitlement, stale backup that may not be
// taken, an expired failing deployment exception, a refused preflight, an
// unanswered scanner manifest change, another release's unfinished
// upgrade, a closed installation) happens before anything changes; an
// upgrade applies in order with writes paused only around the migrations;
// a failure after it began records it failed with its step and reopens the
// installation (fairctl rollback then returns to the previous images).
func TestSTRIDEF014Upgrade(t *testing.T) {
	ctx := context.Background()
	type mut func(f *fakeDB, o *Options)
	refusals := map[string]struct {
		m      mut
		reason string
	}{
		"unsupported source": {func(f *fakeDB, _ *Options) { f.st.Running.Release = "v0.9.0" }, ReasonUnsupported},
		"downgrade":          {func(f *fakeDB, _ *Options) { f.st.Running.Release = "v1.4.0" }, ReasonDowngrade},
		"lapsed entitlement": {func(f *fakeDB, _ *Options) { f.until = "2026-12-31" }, ReasonEntitlement},
		"no licence":         {func(f *fakeDB, _ *Options) { f.until = "" }, ReasonNoLicense},
		"stale backup": {func(f *fakeDB, o *Options) {
			old := time.Now().Add(-25 * time.Hour)
			f.backups = []Backup{{SetID: "s", Purpose: "data", State: "verified", FinishedAt: &old}}
			o.TakeBackup = false
		}, ReasonBackup},
		"expired exception": {func(f *fakeDB, _ *Options) {
			f.expired = []ExpiredException{{ID: "x", Check: "node_fips", Subject: "node/a", Recheck: "failing", Blocks: true}}
		}, ReasonExceptions},
		"preflight": {func(_ *fakeDB, o *Options) {
			o.Preflight = func(context.Context) error { return &Refusal{Reason: ReasonPreflight, Detail: "refused"} }
		}, ReasonPreflight},
		"scanner manifest changed": {func(f *fakeDB, o *Options) {
			f.consent = Consent{State: "granted", Digest: "old"}
			o.Scanner = ScannerDecision{Access: "grant", ManifestSHA256: "old"}
		}, ReasonConsent},
		"another unfinished upgrade": {func(f *fakeDB, _ *Options) {
			f.st.Unfinished = &struct {
				ID              string `json:"id"`
				Release         string `json:"release"`
				ManifestDigest  string `json:"manifest_digest"`
				PreviousRelease string `json:"previous_release"`
			}{"u", "v1.2.5", "22", "v1.2.0"}
		}, ReasonUnfinished},
		"closed": {func(f *fakeDB, _ *Options) { f.st.Installation.State = "closed" }, ReasonState},
	}
	for name, c := range refusals {
		t.Run(name, func(t *testing.T) {
			f := installed("v1.2.0")
			o := target(t, "v1.3.0", "v1.1.0", "v1.2.0")
			c.m(f, &o)
			_, err := Run(ctx, f, &fakePlatform{db: f}, o)
			if r, ok := AsRefusal(err); !ok || r.Reason != c.reason {
				t.Fatalf("%v, want %s", err, c.reason)
			}
			if len(f.calls) != 0 {
				t.Fatalf("a refused upgrade changed things: %v", f.calls)
			}
		})
	}

	t.Run("applies in order", func(t *testing.T) {
		f := installed("v1.2.0")
		f.backups = nil
		f.consent = Consent{State: "granted", Digest: "old"}
		o := target(t, "v1.3.0", "v1.2.0")
		o.Scanner = ScannerDecision{Access: "grant", ManifestSHA256: "cc"}
		rep, err := Run(ctx, f, &fakePlatform{db: f}, o)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"backup", "keep-previous", "begin v1.2.0>v1.3.0", "keys", "roles", "provision", "pause", "migrate", "resume",
			"consent granted", "chart", "finish succeeded "}
		if !slices.Equal(f.calls, want) {
			t.Fatalf("calls %v\nwant  %v", f.calls, want)
		}
		if !rep.BackupTaken || rep.Backup != "set-new" || len(rep.Notes) != 1 || !slices.Equal(rep.Applied, []string{"0200_x"}) || rep.WritesPaused <= 0 {
			t.Fatalf("%+v", rep)
		}
	})

	t.Run("plan only changes nothing", func(t *testing.T) {
		f := installed("v1.2.0")
		o := target(t, "v1.3.0", "v1.2.0")
		o.PlanOnly = true
		rep, err := Run(ctx, f, &fakePlatform{db: f}, o)
		if err != nil || !rep.Planned || len(f.calls) != 0 {
			t.Fatalf("%v %v %v", rep, err, f.calls)
		}
	})

	t.Run("failed migration", func(t *testing.T) {
		f := installed("v1.2.0")
		f.failStep = StepMigrate
		_, err := Run(ctx, f, &fakePlatform{db: f}, target(t, "v1.3.0", "v1.2.0"))
		var se *StepError
		if !errors.As(err, &se) || se.Step != StepMigrate || f.finished != "failed" || f.state != "open" {
			t.Fatalf("%v %v %q %q", err, f.calls, f.finished, f.state)
		}
		if slices.Contains(f.calls, "chart") {
			t.Fatal("the chart was upgraded after a failed migration")
		}
	})

	t.Run("failed chart", func(t *testing.T) {
		f := installed("v1.2.0")
		_, err := Run(ctx, f, &fakePlatform{db: f, failChart: true}, target(t, "v1.3.0", "v1.2.0"))
		var se *StepError
		if !errors.As(err, &se) || se.Step != StepChart || f.calls[len(f.calls)-1] != "finish failed chart" {
			t.Fatalf("%v %v", err, f.calls)
		}
	})

	t.Run("resume of the same upgrade", func(t *testing.T) {
		f := installed("v1.2.0")
		f.st.Installation.State = "upgrading"
		f.st.Unfinished = &struct {
			ID              string `json:"id"`
			Release         string `json:"release"`
			ManifestDigest  string `json:"manifest_digest"`
			PreviousRelease string `json:"previous_release"`
		}{"u", "v1.3.0", "11", "v1.2.0"}
		rep, err := Run(ctx, f, &fakePlatform{db: f}, target(t, "v1.3.0", "v1.2.0"))
		if err != nil || !rep.Resumed || slices.Contains(f.calls, "keep-previous") {
			t.Fatalf("%v %v", err, f.calls)
		}
	})

	t.Run("already at the release", func(t *testing.T) {
		f := installed("v1.3.0")
		f.st.Running.ManifestDigest = "11"
		rep, err := Run(ctx, f, &fakePlatform{db: f}, target(t, "v1.3.0", "v1.2.0"))
		if err != nil || !rep.AlreadyAtThis || len(f.calls) != 0 {
			t.Fatalf("%v %v %v", rep, err, f.calls)
		}
	})
}

type fakeRollback struct {
	st      Status
	prev    Release
	calls   []string
	helmErr error
}

func (f *fakeRollback) Status(context.Context) (Status, error) { return f.st, nil }
func (f *fakeRollback) RecordRollback(_ context.Context, to Release, _, _ string) (string, error) {
	f.calls = append(f.calls, "record "+to.Release)
	return "rb", nil
}
func (f *fakeRollback) Previous(context.Context) (Release, error) { return f.prev, nil }
func (f *fakeRollback) HelmRollback(context.Context) error {
	f.calls = append(f.calls, "helm")
	return f.helmErr
}

func TestRollback(t *testing.T) {
	ctx := context.Background()
	mk := func(prev string, rolled bool) *fakeRollback {
		f := &fakeRollback{prev: Release{Release: prev, ManifestDigest: "00"}}
		f.st.LastUpgrade = &struct {
			ID              string  `json:"id"`
			Release         string  `json:"release"`
			PreviousRelease string  `json:"previous_release"`
			Outcome         *string `json:"outcome"`
			RolledBack      bool    `json:"rolled_back"`
		}{"u", "v1.3.0", "v1.2.0", nil, rolled}
		return f
	}
	f := mk("v1.2.0", false)
	id, from, to, err := Rollback(ctx, f, f, "the new release fails its smoke test", "Op")
	if err != nil || id != "rb" || from != "v1.3.0" || to != "v1.2.0" || !slices.Equal(f.calls, []string{"helm", "record v1.2.0"}) {
		t.Fatalf("%v %v %v %v %v", id, from, to, err, f.calls)
	}
	for name, f := range map[string]*fakeRollback{"rolled back already": mk("v1.2.0", true), "other kept release": mk("v1.1.0", false),
		"no upgrade": {}} {
		if _, _, _, err := Rollback(ctx, f, f, "reason", "Op"); err == nil || len(f.calls) != 0 {
			t.Errorf("%s: %v %v", name, err, f.calls)
		}
	}
	f = mk("v1.2.0", false)
	if _, _, _, err := Rollback(ctx, f, f, " ", "Op"); err == nil || len(f.calls) != 0 {
		t.Errorf("no reason: %v", err)
	}
	f = mk("v1.2.0", false)
	f.helmErr = errors.New("helm failed")
	if _, _, _, err := Rollback(ctx, f, f, "reason", "Op"); err == nil || slices.Contains(f.calls, "record v1.2.0") {
		t.Errorf("a failed helm rollback was recorded: %v", f.calls)
	}
}
