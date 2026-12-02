package license

import "time"

// F-014 T-21 (AC-25, AC-26; design §3.9, ADR-021): what a licence's dates
// mean for the installation. The thresholds and the grace period are
// constants, not settings: no security control depends on them. The
// database computes the same states (install.license_state_at, migration
// 0173); TestLicenseStates holds the two equal.

// State is the installation's licence state.
type State string

// Licence states, computed on read from the current licence and the clock.
const (
	StateValid    State = "valid"    // more than ExpiringDays left
	StateExpiring State = "expiring" // ExpiringDays or fewer left
	StateGrace    State = "grace"    // ended, within GraceDays
	StateLimited  State = "limited"  // ended more than GraceDays ago (OQ9)
	StateNone     State = "none"     // no licence recorded (installs always bring one)
)

// States lists the states in order.
var States = []State{StateValid, StateExpiring, StateGrace, StateLimited, StateNone}

// ExpiringDays is how many days or fewer left make a licence expiring.
const ExpiringDays = 60

// GraceDays is how long the system keeps working fully after not_after
// (OQ9); then it is limited.
const GraceDays = 30

// NoticeDays are the days before not_after at which Platform Admins are
// notified (AC-25), largest first: a threshold is crossed once now is at
// or after not_after minus its days.
var NoticeDays = []int{60, 30, 14, 7}

const day = 24 * time.Hour

// StateAt is the state of a licence ending at notAfter, at now: expiring
// from notAfter - 60 days (inclusive) to notAfter (inclusive), grace after
// notAfter, limited after notAfter + 30 days.
func StateAt(notAfter, now time.Time) State {
	switch {
	case now.Before(notAfter.Add(-ExpiringDays * day)):
		return StateValid
	case !now.After(notAfter):
		return StateExpiring
	case !now.After(notAfter.Add(GraceDays * day)):
		return StateGrace
	default:
		return StateLimited
	}
}

// GraceEnds is when a licence ending at notAfter becomes limited.
func GraceEnds(notAfter time.Time) time.Time { return notAfter.Add(GraceDays * day) }
