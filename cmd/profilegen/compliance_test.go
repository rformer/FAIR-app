package main

import (
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/compliance"
)

// F-014 T-29 (AC-44): release-check's compliance rows follow the gate: a
// missing feature's statements fail the first and name it; drafts fail
// the second.
func TestReleaseCheckComplianceRows(t *testing.T) {
	const root = "../.."
	rows := complianceChecks(root)
	if len(rows) != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	missing, err := compliance.MissingStatements(root)
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].OK != (len(missing) == 0) {
		t.Fatalf("%+v with missing %v", rows[0], missing)
	}
	for _, m := range missing {
		if !strings.Contains(rows[0].Detail, m) {
			t.Fatalf("%q does not name %s", rows[0].Detail, m)
		}
	}
	deps, err := compliance.ReadDependencies(root+"/"+compliance.DependenciesFile, root, false)
	if err != nil {
		t.Fatal(err)
	}
	if rows[1].OK != (deps.Status == compliance.Approved) {
		t.Fatalf("%+v with dependencies %s", rows[1], deps.Status)
	}
}
