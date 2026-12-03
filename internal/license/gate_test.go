package license_test

import (
	"context"
	"errors"
	"testing"

	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-22 (design §3.9): path templates match one segment per {name};
// only a gated operation in the limited state is refused; a state that
// cannot be read refuses nothing unless the last state read was limited.
func TestGate(t *testing.T) {
	for _, c := range []struct {
		template, path string
		want           bool
	}{
		{"/api/v1/scenarios", "/api/v1/scenarios", true},
		{"/api/v1/scenarios", "/api/v1/scenarios/", false},
		{"/api/v1/scenarios", "/api/v1/scenarios/x", false},
		{"/api/v1/analyses/runs/{id}/reproduce", "/api/v1/analyses/runs/abc/reproduce", true},
		{"/api/v1/analyses/runs/{id}/reproduce", "/api/v1/analyses/runs//reproduce", false},
		{"/api/v1/analyses/runs/{id}/reproduce", "/api/v1/analyses/runs/a/b/reproduce", false},
		{"/api/v1/library", "/api/v1/library/starter", false},
	} {
		if got := license.Match(c.template, c.path); got != c.want {
			t.Errorf("Match(%s, %s) = %v", c.template, c.path, got)
		}
	}

	var state license.State
	var err error
	g := license.Gate{State: func(context.Context) (license.State, error) { return state, err }}
	ctx := context.Background()
	for _, s := range license.States {
		state = s
		if got := g.Refuses(ctx, "POST", "/api/v1/scenarios"); got != (s == license.StateLimited) {
			t.Errorf("%s: refuses a new scenario: %v", s, got)
		}
		for _, op := range [][2]string{{"PUT", "/api/v1/scenarios/x"}, {"GET", "/api/v1/scenarios"}, {"POST", "/api/v1/acceptances"},
			{"POST", "/api/v1/register/rollups"}, {"POST", "/api/v1/reports"}, {"POST", "/api/v1/analyses/aggregates"}} {
			if g.Refuses(ctx, op[0], op[1]) {
				t.Errorf("%s: refuses %s %s", s, op[0], op[1])
			}
		}
	}
	// A failed read: the last state read decides; with none, nothing is refused.
	state, err = license.StateLimited, errors.New("database down")
	if !g.Refuses(ctx, "POST", "/api/v1/controls") {
		t.Error("the last state read was limited")
	}
	state = ""
	if g.Refuses(ctx, "POST", "/api/v1/controls") {
		t.Error("no state read: refused")
	}
	if (license.Gate{}).Refuses(ctx, "POST", "/api/v1/controls") {
		t.Error("no reader: refused")
	}

	// Every gated operation is a POST with a reason, listed once.
	seen := map[string]bool{}
	for _, op := range license.GatedOperations {
		k := op.Method + " " + op.Path
		if op.Method != "POST" || op.Why == "" || seen[k] {
			t.Errorf("gated operation %+v", op)
		}
		seen[k] = true
	}
}
