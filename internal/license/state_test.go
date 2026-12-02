package license_test

import (
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-21 (design §3.9): expiring from 60 days left, grace for 30 days
// after the end, then limited (the database's install.license_state_at is
// held equal by TestLicenseStates).
func TestStateAt(t *testing.T) {
	end := time.Date(2028, 1, 15, 0, 0, 0, 0, time.UTC)
	d := 24 * time.Hour
	for _, c := range []struct {
		at   time.Time
		want license.State
	}{
		{end.Add(-61 * d), license.StateValid},
		{end.Add(-60*d - time.Second), license.StateValid},
		{end.Add(-60 * d), license.StateExpiring},
		{end, license.StateExpiring},
		{end.Add(time.Second), license.StateGrace},
		{end.Add(30 * d), license.StateGrace},
		{end.Add(30*d + time.Second), license.StateLimited},
	} {
		if got := license.StateAt(end, c.at); got != c.want {
			t.Errorf("%s: %s, want %s", c.at, got, c.want)
		}
	}
	if !license.GraceEnds(end).Equal(end.Add(30 * d)) {
		t.Error("GraceEnds")
	}
}
