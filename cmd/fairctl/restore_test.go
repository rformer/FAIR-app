package main

import (
	"strings"
	"testing"
)

// F-014 T-26: restore's command line refuses before reaching anything: a
// missing input, a restore in place, the bundled OpenBao.
func TestRestoreCommandLine(t *testing.T) {
	decisions := decisionsFile(t, nil)
	base := []string{"restore", "-decisions", decisions, "-package", "p", "-key", "k", "-backup", "b", "-from", "f", "-keys", "k", "-key-set", "s",
		"-escrow-key", "e", "-signing-key", "s"}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no backup":     {[]string{"restore", "-decisions", decisions}, "-package is required"},
		"in place":      {base, "a restore in place is not yet available"},
		"verify inputs": {[]string{"restore", "verify"}, "-decisions, -package and -key are required"},
	} {
		r := fairctl(t, nil, c.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%s: exit %d, stderr %q", name, r.code, r.stderr)
		}
	}
	r := fairctl(t, nil, append(base, "-new-cluster")...)
	if r.code == exitOK || strings.Contains(r.stdout+r.stderr, "PRIVATE KEY") {
		t.Errorf("restore with missing files: exit %d %q", r.code, r.stderr)
	}
}

func TestRestoreIDStable(t *testing.T) {
	a, b := restoreIDOf("s1", "d1"), restoreIDOf("s1", "d1")
	if a != b || a == restoreIDOf("s2", "d1") || len(a) != 36 || a[14] != '8' {
		t.Fatalf("%s %s", a, b)
	}
}
