package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-21 (AC-22 to AC-28; design §3.9, ADR-021): the installation's
// licence. A licence file is verified offline in Go (internal/license,
// with the release's keys) against the recorded installation and mode,
// then stored by the database (install.install_license for fairctl as
// app_migrator, install.put_license for the Posture API as app_posture),
// which re-checks what it can. Services read the state through
// install.license_state() (LicenseCache), forgetting it when
// SubjectLicenseChanged arrives.

// SubjectLicenseChanged is published (by the iam worker, from the outbox
// row a licence install or a state transition queues): services forget the
// licence state they cached; LicenseTTL stays the fallback.
const SubjectLicenseChanged = "install.license.changed"

// LicenseTTL is how long a service keeps the licence state it read
// (design §3.9: 60 seconds).
const LicenseTTL = 60 * time.Second

// ErrNotInstalled is returned before an installation is recorded: the
// first licence comes with fairctl install.
var ErrNotInstalled = errors.New("install: no installation is recorded; the first licence comes with fairctl install")

// Binding is what a licence is verified against: the recorded
// installation and mode.
func Binding(ctx context.Context, db Querier) (license.Expect, error) {
	var e license.Expect
	err := db.QueryRow(ctx, "SELECT installation_id, mode FROM install.license_binding()").Scan(&e.InstallationID, &e.Mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrNotInstalled
	}
	return e, err
}

// Stored is what storing a licence did.
type Stored struct {
	Outcome           string `json:"outcome"` // installed, replaced or unchanged
	LicenseID         string `json:"license_id"`
	PreviousLicenseID string `json:"previous_license_id,omitempty"`
	LimitedEnded      bool   `json:"limited_ended,omitempty"`
	State             string `json:"state"`
}

func licenseArgs(v *license.Verified) (string, error) {
	c, err := v.Canonical()
	if err != nil {
		return "", err
	}
	return string(c), nil
}

// StoreAsOperator records a verified licence as fairctl (app_migrator),
// actor operator:<operator>.
func StoreAsOperator(ctx context.Context, db Querier, v *license.Verified, operator, reason string) (Stored, error) {
	doc, err := licenseArgs(v)
	if err != nil {
		return Stored{}, err
	}
	var b []byte
	err = db.QueryRow(ctx, "SELECT install.install_license($1::jsonb, $2, $3, $4, $5, nullif($6, ''))", doc, v.Digest, v.Signature, v.KeyID,
		operator, reason).Scan(&b)
	return stored(b, err)
}

// StoreAsUser records a verified licence as the signed DB context's user
// (the Posture API, app_posture; license.manage at the root, a reason).
func StoreAsUser(ctx context.Context, tx Querier, v *license.Verified, reason string) (Stored, error) {
	doc, err := licenseArgs(v)
	if err != nil {
		return Stored{}, err
	}
	var b []byte
	err = tx.QueryRow(ctx, "SELECT install.put_license($1::jsonb, $2, $3, $4, $5)", doc, v.Digest, v.Signature, v.KeyID, reason).Scan(&b)
	return stored(b, err)
}

func stored(b []byte, err error) (Stored, error) {
	if err != nil {
		return Stored{}, AsRefusal(err)
	}
	var s Stored
	return s, json.Unmarshal(b, &s)
}

// AsRefusal turns the database's licence refusals (PF035 with a reason
// hint) into *license.Refusal; ErrNotInstalled for not_installed; other
// errors unchanged.
func AsRefusal(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "PF035" {
		return err
	}
	switch r := license.Reason(pg.Hint); r {
	case license.ReasonInvalid, license.ReasonOtherInstallation, license.ReasonModeNotPermitted, license.ReasonNotYetValid:
		return &license.Refusal{Reason: r, Detail: pg.Message}
	}
	if pg.Hint == "not_installed" {
		return ErrNotInstalled
	}
	return err
}

// RefusedEvent is the license.refused event for a refusal: the reason,
// never the file (AC-23, AC-28). actor is operator:<name> or a user id.
func RefusedEvent(err error, actor, reason string) (audit.Event, bool) {
	r := license.ReasonOf(err)
	if r == "" {
		return audit.Event{}, false
	}
	return audit.Event{Type: "license.refused", Severity: audit.SeverityHigh, Actor: actor, Target: "license", Reason: reason,
		Attributes: map[string]string{"reason_code": string(r)}}, true
}

// Status is install.license_status(): the state, the current licence's
// dates and identifiers, its transitions, and the licences installed
// before it (never a signature).
type Status struct {
	State          string    `json:"state"`
	InstallationID *string   `json:"installation_id"`
	Mode           *string   `json:"mode"`
	License        *Current  `json:"license"`
	History        []History `json:"history"`
}

// Current is the current licence.
type Current struct {
	LicenseID      string          `json:"license_id"`
	Customer       json.RawMessage `json:"customer"`
	InstallationID string          `json:"installation_id"`
	Modes          []string        `json:"modes"`
	IssuedAt       string          `json:"issued_at"`
	NotBefore      time.Time       `json:"not_before"`
	NotAfter       time.Time       `json:"not_after"`
	UpdatesUntil   string          `json:"updates_until"`
	NamedUsers     *int            `json:"named_users"`
	GraceEnds      time.Time       `json:"grace_ends"`
	DaysLeft       int             `json:"days_left"`
	KeyID          string          `json:"key_id"`
	Digest         string          `json:"digest"`
	InstalledAt    time.Time       `json:"installed_at"`
	InstalledBy    string          `json:"installed_by"`
	Events         []Event         `json:"events"`
}

// Event is a recorded licence transition.
type Event struct {
	Kind string    `json:"kind"`
	At   time.Time `json:"at"`
}

// History is a licence installed earlier (or the current one).
type History struct {
	LicenseID    string     `json:"license_id"`
	NotBefore    time.Time  `json:"not_before"`
	NotAfter     time.Time  `json:"not_after"`
	Digest       string     `json:"digest"`
	InstalledAt  time.Time  `json:"installed_at"`
	InstalledBy  string     `json:"installed_by"`
	SupersededAt *time.Time `json:"superseded_at"`
}

// LicenseStatus reads install.license_status() (app_posture, app_migrator).
func LicenseStatus(ctx context.Context, db Querier) (Status, error) {
	var b []byte
	if err := db.QueryRow(ctx, "SELECT install.license_status()").Scan(&b); err != nil {
		return Status{}, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return Status{}, fmt.Errorf("install: licence status: %w", err)
	}
	if s.History == nil {
		s.History = []History{}
	}
	return s, nil
}

// LicenseStateReader reads install.license_state() (app_rw, app_integrate,
// app_posture, app_migrator).
func LicenseStateReader(db Querier) func(context.Context) (license.State, error) {
	return func(ctx context.Context) (license.State, error) {
		var s string
		err := db.QueryRow(ctx, "SELECT install.license_state()").Scan(&s)
		return license.State(s), err
	}
}

// LicenseCache keeps the licence state for a TTL; Forget (on
// SubjectLicenseChanged) makes the next read go to the database, so a new
// licence applies without a restart (AC-27).
type LicenseCache struct {
	read func(context.Context) (license.State, error)
	ttl  time.Duration
	now  func() time.Time

	mu    sync.Mutex
	state license.State
	at    time.Time
}

// NewLicenseCache caches read for ttl.
func NewLicenseCache(read func(context.Context) (license.State, error), ttl time.Duration) *LicenseCache {
	return &LicenseCache{read: read, ttl: ttl, now: time.Now}
}

// State is the licence state: the cached one while fresh, otherwise read
// again. A failed read returns the error (and the last state, if any).
func (c *LicenseCache) State(ctx context.Context) (license.State, error) {
	c.mu.Lock()
	state, at, now := c.state, c.at, c.now()
	c.mu.Unlock()
	if state != "" && now.Sub(at) < c.ttl {
		return state, nil
	}
	got, err := c.read(ctx)
	if err != nil {
		return state, err
	}
	c.mu.Lock()
	c.state, c.at = got, now
	c.mu.Unlock()
	return got, nil
}

// Forget drops the cached state.
func (c *LicenseCache) Forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state, c.at = "", time.Time{}
}
