package postureapi

import (
	"encoding/json"
	"math"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/pkg/authz"
	"github.com/rformer/fair-app/pkg/settings"
)

// The application status of an installation (F-014 T-32, AC-13, AC-55;
// design §3.16, §6.1): the install report, releases and attested facts,
// and the backup sets with their freshness, for holders of posture.view.
// Nothing here is secret: the install records refuse secret-looking
// values on the way in, and backup records hold a destination label, never
// a credential.

// installation is GET /installation: install.status() (the installation,
// its state, decisions and attestations, the release records with their
// install reports) with each report's text, without the latest preflight
// run's report (GET /preflight lists the runs).
func (a *API) installation(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	if !a.view(w, r, p, "") {
		return
	}
	ctx := r.Context()
	var raw []byte
	if err := a.DB.QueryRow(ctx, "SELECT install.status()").Scan(&raw); err != nil {
		fail(w, err)
		return
	}
	var st struct {
		Installation json.RawMessage   `json:"installation"`
		State        string            `json:"state"`
		Decisions    []json.RawMessage `json:"decisions"`
		Releases     []map[string]any  `json:"releases"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		fail(w, err)
		return
	}
	rows, err := a.DB.Query(ctx, "SELECT release_id::text, text FROM install.report_texts()")
	if err != nil {
		fail(w, err)
		return
	}
	texts := map[string]string{}
	var id, text string
	if _, err := pgx.ForEachRow(rows, []any{&id, &text}, func() error { texts[id] = text; return nil }); err != nil {
		fail(w, err)
		return
	}
	if st.Decisions == nil {
		st.Decisions = []json.RawMessage{}
	}
	if st.Releases == nil {
		st.Releases = []map[string]any{}
	}
	for _, rel := range st.Releases {
		rid, _ := rel["id"].(string)
		if t, ok := texts[rid]; ok {
			rel["report_text"] = t
		} else {
			rel["report_text"] = nil
		}
	}
	inst := st.Installation
	if len(inst) == 0 {
		inst = json.RawMessage("null")
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": st.State, "installation": inst, "decisions": st.Decisions, "releases": st.Releases})
}

// BackupSet is one install.backup row as the Posture page shows it.
type BackupSet struct {
	SetID          string          `json:"set_id"`
	Purpose        string          `json:"purpose"`
	Origin         string          `json:"origin"`
	Destination    string          `json:"destination"`
	Release        string          `json:"release"`
	Operator       string          `json:"operator"`
	State          string          `json:"state"`
	PointInTime    *time.Time      `json:"point_in_time"`
	Components     json.RawMessage `json:"components"`
	ManifestDigest *string         `json:"manifest_digest"`
	Error          *string         `json:"error"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
}

// Backup freshness (design §3.11), read as the drift check
// backup_freshness reads it (T-25, posture.backup_scan): the newest
// verified data set by point in time against backup.max_age_hours (24
// hours when the setting is not registered), or none.
const (
	FreshnessFresh = "fresh"
	FreshnessStale = "stale"
	FreshnessNone  = "none"
)

// defaultBackupMaxAge is backup.max_age_hours before it is registered, as
// posture.backup_scan reads it.
const defaultBackupMaxAge = 24

// backupListSize is how many sets GET /backups lists, newest first.
const backupListSize = 50

// backups is GET /backups: the newest sets, the newest verified data set
// and key snapshot, the last scheduled run, and the freshness of the newest
// verified data set against backup.max_age_hours.
func (a *API) backups(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	if !a.view(w, r, p, "") {
		return
	}
	ctx := r.Context()
	rows, err := a.DB.Query(ctx, `SELECT set_id::text, purpose, origin, destination, release, operator, state, point_in_time, components,
		manifest_digest, error, started_at, finished_at FROM install.backups($1)`, backupListSize)
	if err != nil {
		fail(w, err)
		return
	}
	sets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BackupSet, error) {
		var b BackupSet
		var comps []byte
		err := row.Scan(&b.SetID, &b.Purpose, &b.Origin, &b.Destination, &b.Release, &b.Operator, &b.State, &b.PointInTime, &comps,
			&b.ManifestDigest, &b.Error, &b.StartedAt, &b.FinishedAt)
		if len(comps) > 0 {
			b.Components = comps
		}
		return b, err
	})
	if err != nil {
		fail(w, err)
		return
	}
	if sets == nil {
		sets = []BackupSet{}
	}
	snap, err := settings.DBSource{DB: a.DB}.Snapshot(ctx)
	if err != nil {
		fail(w, err)
		return
	}
	maxAge := defaultBackupMaxAge
	if v, ok := snap.Instance[settings.KeyBackupMaxAge]; ok {
		var n int
		if json.Unmarshal(v, &n) == nil {
			maxAge = n
		}
	}
	writeJSON(w, http.StatusOK, backupStatus(sets, maxAge, time.Now()))
}

// backupStatus summarizes the sets (newest started first) at now: the
// newest verified data set is the one with the latest point in time; the
// last scheduled run is the newest finished scheduled data set (as
// install.backup_freshness() selects them).
func backupStatus(sets []BackupSet, maxAge int, now time.Time) map[string]any {
	var newest, keys, scheduled *BackupSet
	for i := range sets {
		s := &sets[i]
		if s.Purpose == "data" && s.State == "verified" && s.PointInTime != nil &&
			(newest == nil || s.PointInTime.After(*newest.PointInTime)) {
			newest = s
		}
		if keys == nil && s.Purpose == "keys" && s.State == "verified" {
			keys = s
		}
		if scheduled == nil && s.Purpose == "data" && s.Origin == "scheduled" && s.State != "running" {
			scheduled = s
		}
	}
	fresh := map[string]any{"state": FreshnessNone, "max_age_hours": maxAge, "age_hours": nil}
	if newest != nil {
		age := now.Sub(*newest.PointInTime).Hours()
		fresh["age_hours"] = math.Round(age*10) / 10
		if age > float64(maxAge) {
			fresh["state"] = FreshnessStale
		} else {
			fresh["state"] = FreshnessFresh
		}
	}
	failed := 0
	for _, s := range sets {
		if s.State == "failed" {
			failed++
		}
	}
	return map[string]any{
		"freshness":           fresh,
		"newest_verified":     newest,
		"newest_key_snapshot": keys,
		"last_scheduled":      scheduled,
		"failed":              failed,
		"sets":                sets,
	}
}
