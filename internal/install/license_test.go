package install

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-21 (AC-27): the cached licence state is kept for the TTL, read
// again after it, and at once after Forget (the NATS nudge).
func TestLicenseCache(t *testing.T) {
	reads, state := 0, license.StateLimited
	var fail error
	c := NewLicenseCache(func(context.Context) (license.State, error) {
		reads++
		return state, fail
	}, time.Minute)
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	ctx := context.Background()
	if s, err := c.State(ctx); err != nil || s != license.StateLimited || reads != 1 {
		t.Fatalf("%s %v %d", s, err, reads)
	}
	state = license.StateValid
	if s, _ := c.State(ctx); s != license.StateLimited || reads != 1 {
		t.Fatalf("within the TTL: %s %d", s, reads)
	}
	c.Forget()
	if s, _ := c.State(ctx); s != license.StateValid || reads != 2 {
		t.Fatalf("after Forget: %s %d", s, reads)
	}
	clock = clock.Add(2 * time.Minute)
	fail = errors.New("down")
	if s, err := c.State(ctx); err == nil || s != license.StateValid {
		t.Fatalf("failed read: %s %v", s, err)
	}
}

// The database's refusals become the licence's reasons.
func TestAsRefusal(t *testing.T) {
	for hint, want := range map[string]license.Reason{"other_installation": license.ReasonOtherInstallation,
		"mode_not_permitted": license.ReasonModeNotPermitted, "not_yet_valid": license.ReasonNotYetValid, "invalid": license.ReasonInvalid} {
		err := AsRefusal(&pgconn.PgError{Code: "PF035", Hint: hint, Message: "m"})
		if license.ReasonOf(err) != want {
			t.Errorf("%s: %v", hint, err)
		}
		ev, ok := RefusedEvent(err, "operator:Jane", "")
		if !ok || ev.Type != "license.refused" || ev.Attributes["reason_code"] != string(want) {
			t.Errorf("%s: %+v", hint, ev)
		}
	}
	if !errors.Is(AsRefusal(&pgconn.PgError{Code: "PF035", Hint: "not_installed"}), ErrNotInstalled) {
		t.Error("not_installed")
	}
	other := &pgconn.PgError{Code: "PF035", Hint: "forbidden"}
	if err := AsRefusal(other); license.ReasonOf(err) != "" || !errors.Is(err, other) {
		t.Error("forbidden is not a refusal")
	}
	if _, ok := RefusedEvent(errors.New("x"), "a", ""); ok {
		t.Error("an error that is not a refusal")
	}
}
