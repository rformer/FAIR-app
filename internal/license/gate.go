package license

import (
	"context"
	"strings"
)

// F-014 T-22 (AC-24, AC-26; design §3.9, D-OQ5, OQ9): the limited state's
// gate. In the limited state the platform refuses exactly the creations OQ9
// lists, with 409 license_limited; everything else continues (new versions
// of existing items, the register's exposure aggregates and roll-ups,
// acceptances, reports and exports, reads, sign-in, audit, posture,
// notifications, backups), and nothing is hidden, deleted or altered.
//
// The list is declared twice and held equal by TestLicenseNeverGatesSecurity:
// here, for the middleware (internal/server.LicenseGate, wired in the risk
// and integrate services), and in the OpenAPI contracts as
// `x-license-gated: true` on exactly these operations. The test also proves
// that no operation of the iam, gateway, posture, audit or notify contracts
// is gated, that no gated operation records a security event, and that the
// middleware matches no other operation of any contract. The licence never
// reads or writes a setting.

// Operation is one gated API operation: its method and its OpenAPI path
// template ({name} matches one path segment), and why OQ9 lists it.
type Operation struct {
	Method string
	Path   string
	Why    string
}

// GatedOperations are OQ9's creations, operation by operation.
var GatedOperations = []Operation{
	{"POST", "/api/v1/analyses/runs", "a new simulation run"},
	{"POST", "/api/v1/analyses/runs/{id}/reproduce", "a reproduction is a new simulation run"},
	{"POST", "/api/v1/scenarios", "creating a scenario"},
	{"POST", "/api/v1/library", "creating a library entry"},
	{"POST", "/api/v1/library/starter/{key}/copy", "copying a starter entry creates a library entry"},
	{"POST", "/api/v1/controls", "creating a control"},
	{"POST", "/api/v1/register/risks", "creating a register risk"},
	{"POST", "/api/v1/risk/imports", "an import (creates scenarios, library entries and controls)"},
	{"POST", "/api/v1/imports/{integration}/batches", "an import (F-011 batches, connector runs included)"},
	{"POST", "/api/v1/register/imports", "an import (creates register risks)"},
	{"POST", "/api/v1/integrations/{id}/run", "a connector run"},
	{"POST", "/api/v1/reports/schedules", "a new report schedule"},
}

// ErrorLimited is the error code of a refusal (409).
const ErrorLimited = "license_limited"

// LimitedDetail explains a refusal.
const LimitedDetail = "the licence has ended and its grace period is over: new scenarios, library entries, controls, register risks, " +
	"simulation runs, imports, connector runs and report schedules wait for a new licence; everything else, " +
	"including new versions of existing items, continues"

// Gate decides whether a request is refused for the licence.
type Gate struct {
	// State reads the licence state (install.LicenseCache.State). On an
	// error it may also return the last state it read.
	State func(context.Context) (State, error)
}

// Refuses reports whether the operation method path (a request's path, not
// a template) is refused now: only a gated operation, only in the limited
// state. When the state cannot be read, the last state read decides; with
// none, nothing is refused: the licence is never a reason to stop work
// (AC-24, AC-26), and a database that cannot be read fails the request on
// its own.
func (g Gate) Refuses(ctx context.Context, method, path string) bool {
	if g.State == nil || !Gated(method, path) {
		return false
	}
	s, _ := g.State(ctx)
	return s == StateLimited
}

// Gated reports whether method and path (a request's path) name one of
// GatedOperations.
func Gated(method, path string) bool {
	for _, op := range GatedOperations {
		if op.Method == method && Match(op.Path, path) {
			return true
		}
	}
	return false
}

// Match reports whether path matches the OpenAPI path template: the same
// segments, a {name} segment matching any one non-empty segment. A
// trailing slash or an empty segment never matches.
func Match(template, path string) bool {
	ts := strings.Split(template, "/")
	ps := strings.Split(path, "/")
	if len(ts) != len(ps) {
		return false
	}
	for i, t := range ts {
		if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
			if ps[i] == "" {
				return false
			}
			continue
		}
		if t != ps[i] {
			return false
		}
	}
	return true
}
