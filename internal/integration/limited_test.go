package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-22 (OQ9): in the licence's limited state the runner claims
// nothing (connector runs wait; no failure is counted); LimitedBy is
// limited only for a limited state, the last one read when reading fails.
func TestRunnerWaitsWhenLimited(t *testing.T) {
	ctx := context.Background()
	// No database: a claim would panic.
	out, err := Runner{Limited: func(context.Context) bool { return true }}.Step(ctx)
	if out != nil || err != nil {
		t.Fatalf("limited: %v %v", out, err)
	}
	for _, c := range []struct {
		s    license.State
		err  error
		want bool
	}{
		{license.StateLimited, nil, true},
		{license.StateGrace, nil, false},
		{license.StateNone, nil, false},
		{license.StateLimited, errors.New("down"), true},
		{"", errors.New("down"), false},
	} {
		if got := LimitedBy(func(context.Context) (license.State, error) { return c.s, c.err })(ctx); got != c.want {
			t.Errorf("%q %v: %v", c.s, c.err, got)
		}
	}
}
