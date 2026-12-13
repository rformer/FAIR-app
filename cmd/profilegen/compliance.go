package main

// F-014 T-29 (F-014-AC-44; design §3.13): the release refuses statements
// not signed off or failing their checks, and an approved feature with
// implemented tasks (a task Done in its tasks.md) without statements.

import (
	"path/filepath"
	"strings"

	"github.com/rformer/fair-app/internal/compliance"
	"github.com/rformer/fair-app/internal/profilegen"
)

func complianceChecks(root string) []profilegen.Check {
	var out []profilegen.Check
	missing, err := compliance.MissingStatements(root)
	detail := "every approved feature with implemented tasks has compliance/statements/<feature>.yaml"
	switch {
	case err != nil:
		detail = err.Error()
	case len(missing) > 0:
		detail = "no statements for " + strings.Join(missing, ", ")
	}
	out = append(out, profilegen.Check{Name: "Every feature in the release has control statements", OK: err == nil && len(missing) == 0, Detail: detail})

	detail = "every statements file and compliance/dependencies.yaml is approved and passes its checks"
	_, err = compliance.LoadDir(filepath.Join(root, compliance.StatementsDir), root, true)
	if err == nil {
		_, err = compliance.ReadDependencies(filepath.Join(root, compliance.DependenciesFile), root, true)
	}
	if err != nil {
		detail = strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	out = append(out, profilegen.Check{Name: "The control statements are signed off", OK: err == nil, Detail: detail})
	return out
}
