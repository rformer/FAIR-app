// Package upgrade holds `fairctl upgrade` and `fairctl rollback` (F-014
// T-28; AC-29 to AC-34; design §3.10; ADR-005 amendment 2): the rules an
// upgrade is checked against before anything changes (the window and the
// downgrade rule, the licence's update entitlement, a verified backup no
// older than 24 hours, no expired failing deployment exception, the
// scanner's consent for a changed permission manifest), the release notes
// of every release crossed, and the order the upgrade applies in. The
// cluster, the key store and the database are reached through the
// Database and Platform interfaces (cmd/fairctl gives the real ones, tests
// fakes), so the order and the refusals are tested without a cluster
// (TestSTRIDEF014Upgrade).
package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Refusal reasons: an upgrade or a rollback refused before anything
// changed.
const (
	ReasonUnsupported = "unsupported_source"   // not in the package's upgrade_from window
	ReasonDowngrade   = "downgrade"            // the package is older than the running release
	ReasonUnfinished  = "upgrade_unfinished"   // another release's upgrade is unfinished
	ReasonState       = "installation_state"   // the installation is not open
	ReasonNoRelease   = "no_running_release"   // no release record to upgrade from
	ReasonEntitlement = "not_entitled"         // the licence's updates_until does not cover the release
	ReasonNoLicense   = "no_license"           // no licence is installed
	ReasonBackup      = "no_recent_backup"     // no verified backup within 24 hours and none taken
	ReasonExceptions  = "expired_exceptions"   // an expired deployment exception has not passed its re-check
	ReasonConsent     = "scanner_consent"      // the scanner's permission manifest changed and the decisions do not answer
	ReasonPreflight   = "preflight_refused"    // the new release's preflight refused
	ReasonNoUpgrade   = "nothing_to_roll_back" // rollback: the newest release record is not an upgrade
)

// Refusal is an upgrade refused before it changed anything.
type Refusal struct {
	Reason string
	Detail string
	// UpgradeFirst names the release to upgrade to first (unsupported
	// source, AC-29).
	UpgradeFirst string
}

func (r *Refusal) Error() string {
	s := "upgrade refused (" + r.Reason + "): " + r.Detail
	if r.UpgradeFirst != "" {
		s += "; upgrade to " + r.UpgradeFirst + " first"
	}
	return s
}

func refuse(reason, format string, a ...any) *Refusal {
	return &Refusal{Reason: reason, Detail: fmt.Sprintf(format, a...)}
}

// AsRefusal returns the refusal err holds.
func AsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	ok := errors.As(err, &r)
	return r, ok
}

// Version is a release version vMAJOR.MINOR.PATCH[-PRERELEASE].
type Version struct {
	Major, Minor, Patch int
	Pre                 string
}

var versionRE = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$`)

// ParseVersion reads a release version.
func ParseVersion(s string) (Version, error) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("%q is not a release version (vMAJOR.MINOR.PATCH)", s)
	}
	var v Version
	var err error
	for i, p := range []*int{&v.Major, &v.Minor, &v.Patch} {
		if *p, err = strconv.Atoi(m[i+1]); err != nil {
			return Version{}, fmt.Errorf("%q: %w", s, err)
		}
	}
	v.Pre = m[4]
	return v, nil
}

func (v Version) String() string {
	s := fmt.Sprintf("v%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}

// Compare orders versions as semantic versioning does (a pre-release
// before its release; pre-release identifiers numerically or as text).
func Compare(a, b Version) int {
	for _, d := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Pre == b.Pre:
		return 0
	case a.Pre == "":
		return 1
	case b.Pre == "":
		return -1
	}
	pa, pb := strings.Split(a.Pre, "."), strings.Split(b.Pre, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil && na != nb:
			if na < nb {
				return -1
			}
			return 1
		case ea == nil && eb != nil:
			return -1
		case ea != nil && eb == nil:
			return 1
		case pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return len(pa) - len(pb)
}

// CheckWindow applies the upgrade window (design §3.10, ADR-005 amendment
// 2, AC-29): from must be one of the package's upgrade_from releases, or an
// earlier patch of the same minor line; a release older than from is a
// downgrade. A refusal for an unsupported source names the release to
// upgrade to first: the oldest release of the window.
func CheckWindow(from, to string, upgradeFrom []string) error {
	f, err := ParseVersion(from)
	if err != nil {
		return refuse(ReasonUnsupported, "the running release: %v", err)
	}
	t, err := ParseVersion(to)
	if err != nil {
		return refuse(ReasonUnsupported, "the package's release: %v", err)
	}
	switch c := Compare(f, t); {
	case c > 0:
		return refuse(ReasonDowngrade, "the installation runs %s; %s is older, and a downgrade is refused (restore a backup to return to an earlier schema)", from, to)
	case c == 0:
		return nil
	}
	if slices.Contains(upgradeFrom, from) {
		return nil
	}
	if f.Major == t.Major && f.Minor == t.Minor {
		return nil // an earlier patch of the same minor line
	}
	r := refuse(ReasonUnsupported, "%s upgrades from %s and earlier patches of its own minor line, not from %s", to, windowText(upgradeFrom), from)
	r.UpgradeFirst = oldest(upgradeFrom)
	return r
}

func windowText(l []string) string {
	if len(l) == 0 {
		return "no earlier minor line"
	}
	return strings.Join(l, ", ")
}

// oldest is the oldest valid release of l ("" when none).
func oldest(l []string) string {
	var best *Version
	for _, s := range l {
		v, err := ParseVersion(s)
		if err != nil {
			continue
		}
		if best == nil || Compare(v, *best) < 0 {
			best = &v
		}
	}
	if best == nil {
		return ""
	}
	return best.String()
}

// DateLayout is the form of the package's minor_first_released and the
// licence's updates_until.
const DateLayout = "2006-01-02"

// CheckEntitlement applies the licence's update entitlement (design §3.9,
// §3.10, OQ8, AC-30): the release's minor line must have been first
// released on or before updates_until; patches of such a minor share its
// first release date, so they are covered too.
func CheckEntitlement(release, minorFirstReleased, updatesUntil string) error {
	if strings.TrimSpace(updatesUntil) == "" {
		return refuse(ReasonNoLicense, "no licence is installed; install one with fairctl license install")
	}
	first, err := time.Parse(DateLayout, minorFirstReleased)
	if err != nil {
		return refuse(ReasonEntitlement, "the package's minor_first_released %q is not a date", minorFirstReleased)
	}
	until, err := time.Parse(DateLayout, updatesUntil)
	if err != nil {
		return refuse(ReasonEntitlement, "the licence's updates_until %q is not a date", updatesUntil)
	}
	if first.After(until) {
		return refuse(ReasonEntitlement, "the licence's updates end %s; %s's minor line was first released %s: renew the licence (fairctl license install) before upgrading",
			updatesUntil, release, minorFirstReleased)
	}
	return nil
}

// MaxBackupAge is how old the newest verified backup may be (design §4:
// upgrades always require a backup no older than 24 hours).
const MaxBackupAge = 24 * time.Hour

// Backup is a recorded backup set as the upgrade reads it.
type Backup struct {
	SetID      string
	Purpose    string // data or keys
	State      string // running, verified or failed
	FinishedAt *time.Time
}

// FreshBackup returns the newest verified data set finished within
// MaxBackupAge of now, or nil.
func FreshBackup(sets []Backup, now time.Time) *Backup {
	var best *Backup
	for i := range sets {
		b := sets[i]
		if b.Purpose != "data" || b.State != "verified" || b.FinishedAt == nil || now.Sub(*b.FinishedAt) > MaxBackupAge {
			continue
		}
		if best == nil || b.FinishedAt.After(*best.FinishedAt) {
			best = &sets[i]
		}
	}
	return best
}

// ExpiredException is an expired deployment exception
// (posture.expired_deployment_exceptions(), F-014 T-16).
type ExpiredException struct {
	ID        string
	Check     string
	Subject   string
	ExpiresAt time.Time
	Recheck   string // pending, passed, failing or unverified
	Blocks    bool
}

// CheckExceptions refuses while an expired deployment exception has not
// passed its re-check (design §3.8: failing, unverified or pending).
func CheckExceptions(ex []ExpiredException) error {
	var names []string
	for _, e := range ex {
		if e.Blocks {
			names = append(names, fmt.Sprintf("%s on %s (expired %s, re-check %s)", e.Check, e.Subject, e.ExpiresAt.UTC().Format(time.RFC3339), e.Recheck))
		}
	}
	if len(names) == 0 {
		return nil
	}
	return refuse(ReasonExceptions, "expired deployment exceptions have not passed their re-check: %s; fix the finding, or renew the exception in the application (dual approval), then run a preflight",
		strings.Join(names, "; "))
}

// Consent is the scanner's Kubernetes-access consent (F-015 T-30).
type Consent struct {
	State  string // undecided, requested, granted, declined, revoked
	Digest string // the permission manifest consented to
}

// ScannerDecision is the decisions file's scanner answer.
type ScannerDecision struct {
	Access         string // grant or decline
	ManifestSHA256 string
}

// Consent actions at an upgrade.
const (
	ConsentKeep    = ""        // nothing to record
	ConsentGrant   = "granted" // the changed manifest granted again
	ConsentRevoke  = "revoked" // the changed manifest declined
	ConsentRequest = "requested"
)

// ConsentAction decides what the upgrade records for the scanner's consent
// before the new services start (AC-31; F-015-AC-39, AC-40): when access
// is granted for another permission manifest than the new release's, the
// decisions file must answer again (grant naming the new manifest's
// SHA-256, or decline); a decisions grant of a declined or revoked access
// becomes a request an administrator acknowledges in the application.
func ConsentAction(c Consent, d ScannerDecision, current string) (string, error) {
	switch c.State {
	case "granted":
		if strings.EqualFold(c.Digest, current) {
			if d.Access == "decline" {
				return ConsentRevoke, nil
			}
			return ConsentKeep, nil
		}
		switch {
		case d.Access == "decline":
			return ConsentRevoke, nil
		case strings.EqualFold(d.ManifestSHA256, current):
			return ConsentGrant, nil
		}
		return "", refuse(ReasonConsent, "this release changes the posture scanner's permissions (permission manifest SHA-256 %s; consented to %s): review deploy/k8s/permission-manifest.json in the package, then set scanner.manifest_sha256 to %s in the decisions file, or scanner.access to decline",
			current, c.Digest, current)
	case "declined", "revoked":
		if d.Access == "grant" {
			if !strings.EqualFold(d.ManifestSHA256, current) {
				return "", refuse(ReasonConsent, "scanner.manifest_sha256 is not this release's permission manifest (%s): review it again", current)
			}
			return ConsentRequest, nil
		}
	}
	return ConsentKeep, nil
}

// Note is a crossed release's notes.
type Note struct {
	Release string `json:"release"`
	Text    string `json:"text"`
}

var notesRE = regexp.MustCompile(`^(v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\.md$`)

// CrossedNotes reads the notes of every release after from up to and
// including to from the package's notes/ directory (design §3.10, AC-32),
// oldest first. A missing notes file of the target release is an error;
// the window's other releases' notes are shown when present.
func CrossedNotes(dir, from, to string) ([]Note, error) {
	f, err := ParseVersion(from)
	if err != nil {
		return nil, err
	}
	t, err := ParseVersion(to)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("the package's notes: %w", err)
	}
	type nv struct {
		v Version
		n Note
	}
	var out []nv
	seenTarget := false
	for _, e := range ents {
		m := notesRE.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		v, err := ParseVersion(m[1])
		if err != nil || Compare(v, f) <= 0 || Compare(v, t) > 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- a file of the verified package
		if err != nil {
			return nil, err
		}
		if Compare(v, t) == 0 {
			seenTarget = true
		}
		out = append(out, nv{v, Note{Release: m[1], Text: string(b)}})
	}
	if !seenTarget {
		return nil, fmt.Errorf("the package has no notes for %s", to)
	}
	slices.SortFunc(out, func(a, b nv) int { return Compare(a.v, b.v) })
	notes := make([]Note, len(out))
	for i, x := range out {
		notes[i] = x.n
	}
	return notes, nil
}
