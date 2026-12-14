package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Plan is what Run would do, read without changing anything (`iam migrate
// -plan`; fairctl upgrade shows it before an upgrade, F-014 T-28, AC-31,
// design §3.10): the migrations not yet applied, the release's profile
// packages not yet loaded, and how the active profile's package changes
// when the release brings a newer version of it (F-015-AC-07).
type Plan struct {
	// Pending are the migrations Run would apply, in order.
	Pending []string `json:"pending_migrations"`
	// Applied counts the migrations already recorded.
	Applied int `json:"applied"`
	// Packages are the release's profile packages ("id@version") and
	// whether posture.sync_packages would import them (new) or find them
	// (loaded).
	Packages []PackagePlan `json:"packages"`
	// ActiveProfile is the installation's active profile ("id@version"),
	// "" before the posture seed.
	ActiveProfile string `json:"active_profile"`
	// NewerProfile is the release's newest version of the active profile
	// when it is newer than the active one ("" otherwise); ProfileChanges
	// are its settings' differences from the active version. The profile
	// switches to it only through F-015's dual-approved switch.
	NewerProfile   string          `json:"newer_profile"`
	ProfileChanges []SettingChange `json:"profile_changes"`
}

// PackagePlan is one of the release's profile packages.
type PackagePlan struct {
	Package string `json:"package"`
	State   string `json:"state"` // new or loaded
}

// SettingChange is a setting whose default or bound differs between the
// active profile version and the release's newer one.
type SettingChange struct {
	Key         string          `json:"key"`
	Change      string          `json:"change"` // added, removed or changed
	FromDefault json.RawMessage `json:"from_default,omitempty"`
	ToDefault   json.RawMessage `json:"to_default,omitempty"`
	FromBound   json.RawMessage `json:"from_bound,omitempty"`
	ToBound     json.RawMessage `json:"to_bound,omitempty"`
}

// PlanRun reads the plan over conn (app_migrator), in a read-only
// transaction as fair_owner (the role Run applies migrations as). A
// recorded migration whose file changed is ErrChecksum, as Run would
// stop.
func PlanRun(ctx context.Context, conn *pgx.Conn, migrations fs.FS, rel Release) (Plan, error) {
	p := Plan{Pending: []string{}, Packages: []PackagePlan{}, ProfileChanges: []SettingChange{}}
	names, err := fs.Glob(migrations, "*.sql")
	if err != nil {
		return p, err
	}
	if len(names) == 0 {
		return p, errors.New("migrate: no migrations found")
	}
	slices.Sort(names)
	type pkg struct {
		id, version string
		settings    map[string]setting
	}
	var pkgs []pkg
	for _, raw := range rel.ProfilePackages {
		var doc struct {
			Profile struct {
				ID      string `json:"id"`
				Version string `json:"version"`
			} `json:"profile"`
			Settings map[string]setting `json:"settings"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return p, fmt.Errorf("migrate: a profile package: %w", err)
		}
		pkgs = append(pkgs, pkg{doc.Profile.ID, doc.Profile.Version, doc.Settings})
	}
	opts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	err = pgx.BeginTxFunc(ctx, conn, opts, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
			return err
		}
		recorded := map[string]string{}
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('fair_meta.schema_migrations') IS NOT NULL").Scan(&exists); err != nil {
			return err
		}
		if exists {
			rows, err := tx.Query(ctx, "SELECT version, sha256 FROM fair_meta.schema_migrations")
			if err != nil {
				return err
			}
			for rows.Next() {
				var v, s string
				if err := rows.Scan(&v, &s); err != nil {
					rows.Close()
					return err
				}
				recorded[v] = s
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		for _, n := range names {
			if !nameRE.MatchString(n) {
				return fmt.Errorf("migrate: bad migration file name %q", n)
			}
			version := strings.TrimSuffix(n, ".sql")
			got, ok := recorded[version]
			if !ok {
				p.Pending = append(p.Pending, version)
				continue
			}
			body, err := fs.ReadFile(migrations, n)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(body)
			if hex.EncodeToString(sum[:]) != got {
				return fmt.Errorf("%w for %s (applied %s); refusing to continue", ErrChecksum, version, got)
			}
			p.Applied++
		}
		// Packages loaded and the active profile (absent before the posture
		// schema exists: a fresh database).
		loaded := map[string]bool{}
		var postureExists bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('posture.profile') IS NOT NULL AND to_regclass('posture.active_profile') IS NOT NULL").
			Scan(&postureExists); err != nil {
			return err
		}
		active := map[string]setting{}
		var activeID, activeVersion string
		if postureExists {
			// The posture tables answer only their definer (forced RLS,
			// design §5 access model); app_migrator reads them as it, as
			// dbbootstrap.InstallMACKey does, in this read-only transaction.
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE posture_definer"); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "SELECT id || '@' || version FROM posture.profile WHERE kind = 'builtin'")
			if err != nil {
				return err
			}
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					rows.Close()
					return err
				}
				loaded[s] = true
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			err = tx.QueryRow(ctx, "SELECT profile_id, version FROM posture.active_profile").Scan(&activeID, &activeVersion)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			default:
				rows, err := tx.Query(ctx, `SELECT key, default_value, bound FROM posture.profile_value WHERE profile_id = $1 AND version = $2`,
					activeID, activeVersion)
				if err != nil {
					return err
				}
				for rows.Next() {
					var k string
					var def, bound []byte
					if err := rows.Scan(&k, &def, &bound); err != nil {
						rows.Close()
						return err
					}
					active[k] = setting{Default: def, Bound: bound}
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					return err
				}
				p.ActiveProfile = activeID + "@" + activeVersion
			}
		}
		for _, k := range pkgs {
			name := k.id + "@" + k.version
			st := "new"
			if loaded[name] {
				st = "loaded"
			}
			p.Packages = append(p.Packages, PackagePlan{Package: name, State: st})
		}
		if p.ActiveProfile == "" {
			return nil
		}
		var newest *pkg
		for i := range pkgs {
			if pkgs[i].id == activeID && compareVersions(pkgs[i].version, activeVersion) > 0 &&
				(newest == nil || compareVersions(pkgs[i].version, newest.version) > 0) {
				newest = &pkgs[i]
			}
		}
		if newest == nil {
			return nil
		}
		p.NewerProfile = newest.id + "@" + newest.version
		p.ProfileChanges = settingChanges(active, newest.settings)
		return nil
	})
	return p, err
}

// setting is a profile package's setting (default and bound, JSON).
type setting struct {
	Default json.RawMessage `json:"default"`
	Bound   json.RawMessage `json:"bound"`
}

func settingChanges(from, to map[string]setting) []SettingChange {
	keys := map[string]bool{}
	for k := range from {
		keys[k] = true
	}
	for k := range to {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	slices.Sort(sorted)
	out := []SettingChange{}
	for _, k := range sorted {
		f, inFrom := from[k]
		t, inTo := to[k]
		switch {
		case !inFrom:
			out = append(out, SettingChange{Key: k, Change: "added", ToDefault: compact(t.Default), ToBound: compact(t.Bound)})
		case !inTo:
			out = append(out, SettingChange{Key: k, Change: "removed", FromDefault: compact(f.Default), FromBound: compact(f.Bound)})
		case !jsonEqual(f.Default, t.Default) || !jsonEqual(f.Bound, t.Bound):
			out = append(out, SettingChange{Key: k, Change: "changed", FromDefault: compact(f.Default), ToDefault: compact(t.Default),
				FromBound: compact(f.Bound), ToBound: compact(t.Bound)})
		}
	}
	return out
}

func compact(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return b
	}
	return buf.Bytes()
}

// jsonEqual compares two JSON values by meaning (jsonb normalizes key
// order and spacing).
func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return bytes.Equal(ja, jb)
}

// compareVersions compares dotted numeric versions ("1.11.0"); a part that
// is not a number compares as text.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		switch {
		case ex == nil && ey == nil && nx != ny:
			if nx < ny {
				return -1
			}
			return 1
		case (ex != nil || ey != nil) && x != y:
			return strings.Compare(x, y)
		}
	}
	return 0
}
