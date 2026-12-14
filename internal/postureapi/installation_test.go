package postureapi

import (
	"testing"
	"time"
)

// F-014 T-32 (AC-55): the Backups section's summary. Freshness is the
// newest verified data set's point in time against backup.max_age_hours:
// none without one; the newest by point in time decides; key snapshots
// and failed or running sets never make data fresh; the last scheduled run
// is the newest finished data set of the CronJob (as T-25's drift check).
func TestBackupStatus(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	at := func(h float64) *time.Time { x := now.Add(-time.Duration(h * float64(time.Hour))); return &x }
	set := func(id, purpose, origin, state string, pit *time.Time) BackupSet {
		return BackupSet{SetID: id, Purpose: purpose, Origin: origin, State: state, PointInTime: pit}
	}
	for _, c := range []struct {
		name      string
		sets      []BackupSet
		maxAge    int
		state     string
		newest    string
		keys      string
		scheduled string
		failed    int
		age       any
	}{
		{"nothing", nil, 24, FreshnessNone, "", "", "", 0, nil},
		{"fresh", []BackupSet{set("r", "data", "scheduled", "running", nil), set("a", "data", "scheduled", "verified", at(3))}, 24,
			FreshnessFresh, "a", "", "a", 0, 3.0},
		{"stale behind a failure", []BackupSet{set("f", "data", "scheduled", "failed", nil), set("k", "keys", "manual", "verified", at(1)),
			set("a", "data", "manual", "verified", at(30))}, 24, FreshnessStale, "a", "k", "f", 1, 30.0},
		{"newest by point in time", []BackupSet{set("b", "data", "manual", "verified", at(2.25)), set("a", "data", "manual", "verified", at(1))},
			6, FreshnessFresh, "a", "", "", 0, 1.0},
		{"keys only, a scheduled key snapshot", []BackupSet{set("k", "keys", "scheduled", "verified", at(1))}, 24, FreshnessNone, "", "k", "", 0, nil},
	} {
		got := backupStatus(c.sets, c.maxAge, now)
		fr := got["freshness"].(map[string]any)
		id := func(k string) string {
			if s, _ := got[k].(*BackupSet); s != nil {
				return s.SetID
			}
			return ""
		}
		if fr["state"] != c.state || fr["age_hours"] != c.age || id("newest_verified") != c.newest || id("newest_key_snapshot") != c.keys ||
			id("last_scheduled") != c.scheduled || got["failed"] != c.failed {
			t.Errorf("%s: %v %v newest=%s keys=%s scheduled=%s failed=%v", c.name, fr["state"], fr["age_hours"], id("newest_verified"),
				id("newest_key_snapshot"), id("last_scheduled"), got["failed"])
		}
	}
}
