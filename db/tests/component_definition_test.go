package tests

import (
	"context"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/oscal"
	"github.com/rformer/fair-app/internal/posture"
)

// F-014 T-29 (F-014-AC-46; design §3.13): the install records the release's
// component definition digest (install.begin_install), the running release
// is the latest succeeded release record (install.running_release, for
// app_posture only), and the posture exports carry its version and digest
// in the component definition's back-matter resource.
func TestExportsReferenceComponentDefinitionDB(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	seedPosture(t, e)
	for _, role := range []string{"app_rw", "app_gateway", "app_audit", "app_notify", "app_integrate"} {
		if got := e.adminState("SET ROLE " + role + "; PERFORM install.running_release()"); got != "42501" {
			t.Errorf("%s reads the running release: %s", role, got)
		}
	}
	load := func() posture.ExportSnapshot {
		t.Helper()
		s, err := posture.LoadExportSnapshot(ctx, e.posturePool())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := load(); s.Release != nil {
		t.Fatalf("a release before any: %+v", s.Release)
	}

	c := installer(t, e)
	cd := strings.Repeat("c", 64)
	var rel, again string
	if err := c.QueryRow(ctx, "SELECT install.begin_install($1, 'acme', 'self-hosted', 'v1.4.0', $2, $3, $4, 'Ops Olga')::text",
		testInstallation, strings.Repeat("a", 64), strings.Repeat("b", 64), cd).Scan(&rel); err != nil {
		t.Fatal(err)
	}
	// The older seven-argument form resumes the same release record.
	if err := c.QueryRow(ctx, "SELECT install.begin_install($1, 'acme', 'self-hosted', 'v1.4.0', $2, $3, 'Ops Olga')::text",
		testInstallation, strings.Repeat("a", 64), strings.Repeat("b", 64)).Scan(&again); err != nil || again != rel {
		t.Fatalf("resume: %s %v", again, err)
	}
	if got := e.adminQuery("SELECT component_definition_digest FROM install.release WHERE id = '" + rel + "'"); got != cd {
		t.Fatalf("recorded digest %q", got)
	}
	if s := load(); s.Release != nil {
		t.Fatalf("an unfinished release runs: %+v", s.Release)
	}
	if _, err := c.Exec(ctx, "SELECT install.finish_release($1, 'succeeded')", rel); err != nil {
		t.Fatal(err)
	}
	s := load()
	if s.Release == nil || s.Release.Version != "v1.4.0" || s.Release.ComponentDefinitionDigest != cd {
		t.Fatalf("running release %+v", s.Release)
	}
	b, err := posture.ExportAssessmentResults(s)
	if err != nil {
		t.Fatal(err)
	}
	doc, _, err := oscal.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range *doc.AssessmentResults.BackMatter.Resources {
		if r.Rlinks != nil && (*(*r.Rlinks)[0].Hashes)[0].Value == cd {
			found = true
		}
	}
	if !found {
		t.Fatal("the Assessment Results do not reference the component definition by digest")
	}

	// A later failed upgrade leaves the running release as it was; a
	// succeeded one replaces it (without a digest: no rlink then).
	var up string
	if err := c.QueryRow(ctx, "SELECT install.start_release('v1.5.0', 'upgrade', $1, NULL, NULL, 'Ops Olga')::text", strings.Repeat("d", 64)).Scan(&up); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SELECT install.finish_release($1, 'failed')", up); err != nil {
		t.Fatal(err)
	}
	if s := load(); s.Release == nil || s.Release.Version != "v1.4.0" {
		t.Fatalf("after a failed upgrade: %+v", s.Release)
	}
	if err := c.QueryRow(ctx, "SELECT install.start_release('v1.5.0', 'upgrade', $1, NULL, NULL, 'Ops Olga')::text", strings.Repeat("e", 64)).Scan(&up); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SELECT install.finish_release($1, 'succeeded')", up); err != nil {
		t.Fatal(err)
	}
	if s := load(); s.Release == nil || s.Release.Version != "v1.5.0" || s.Release.ComponentDefinitionDigest != "" {
		t.Fatalf("after an upgrade: %+v", s.Release)
	}
}
