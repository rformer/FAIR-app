package posture

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/oscal"
)

// deploymentFixture is the Assessment Results fixture with two open
// deployment exceptions: an install-time one, active, on the drift check
// pod_hardening (whose finding the scanner reports), and a renewed one on a
// preflight-only check, expired with an unverified re-check.
func deploymentFixture() ExportSnapshot {
	s := arFixture()
	at := s.AsOf
	s.DeploymentExceptions = []SnapshotDeploymentException{
		{ID: "9e000000-0000-4000-8000-000000000001", CheckID: "pod_hardening", CheckSource: "drift", Subject: "fair/iam", Severity: "high",
			Controls: []string{"CM-7", "AC-6(10)"}, Finding: json.RawMessage(`{"subject":"fair/iam","hard_floor":false}`),
			Reason: "vendor image fix scheduled for Q1", Operator: "Ops Olga", OwnerID: "00000000-0000-4000-8000-00000000f001",
			ApprovedBy: "00000000-0000-4000-8000-00000000f001", CreatedAt: at.Add(-30 * 24 * time.Hour), ExpiresAt: at.Add(60 * 24 * time.Hour),
			State: "active"},
		{ID: "9e000000-0000-4000-8000-000000000002", CheckID: "kubernetes_version", CheckSource: "preflight", Subject: "cluster", Severity: "medium",
			Controls: []string{"SI-2"}, Finding: json.RawMessage(`{"subject":"cluster","hard_floor":false}`), Reason: "upgrade booked",
			OwnerID: "0d6c7c0e-0000-4000-8000-000000000001", ApprovedBy: "0d6c7c0e-0000-4000-8000-000000000002",
			CreatedAt: at.Add(-100 * 24 * time.Hour), ExpiresAt: at.Add(-24 * time.Hour), RenewedFrom: "9e000000-0000-4000-8000-000000000003",
			State: "expired", Recheck: RecheckUnverified},
	}
	return s
}

// F-014 T-16 (design §3.8): the Assessment Results report each control of
// an overridden check "not satisfied, excepted"; the document validates
// against the pinned OSCAL schema.
func TestAssessmentResultsDeploymentExceptions(t *testing.T) {
	s := deploymentFixture()
	_, ar := exportAR(t, s)
	var excepted []oscal.Finding
	for _, f := range *ar.Results[0].Findings {
		if slices.Contains(propValue(f.Props, "fair-assessment-status"), "excepted") {
			excepted = append(excepted, f)
		}
	}
	// pod_hardening: ac-6.10 and cm-7; kubernetes_version: si-2.
	if len(excepted) != 3 {
		t.Fatalf("excepted findings: %d", len(excepted))
	}
	for _, f := range excepted {
		if f.Target.Status.State != "not-satisfied" || f.Target.Status.Reason != "other" ||
			!strings.HasPrefix(f.Target.Status.Remarks, "Not satisfied, excepted: deployment exception ") {
			t.Errorf("%s: %+v", f.Title, f.Target)
		}
	}
	if got := propValue(excepted[0].Props, "fair-deployment-exception"); len(got) != 1 || got[0] != "9e000000-0000-4000-8000-000000000002" {
		t.Errorf("first by expiry: %v", got)
	}
	if excepted[1].RelatedObservations == nil { // pod_hardening is assessed: related to its observation
		t.Error("no related check observation")
	}
	// No deployment exception: the document is as before (reproducible exports).
	plain := arFixture()
	a, _ := exportAR(t, plain)
	plain.DeploymentExceptions = []SnapshotDeploymentException{}
	b, _ := exportAR(t, plain)
	if string(a) != string(b) {
		t.Error("an empty deployment exception list changed the document")
	}
	j, _ := json.Marshal(arFixture())
	if strings.Contains(string(j), "deployment_exceptions") {
		t.Error("snapshots without deployment exceptions changed their recorded form")
	}
}

// The POA&M has one item per open deployment exception, cross-referenced
// with the Assessment Results' findings by UUID, and validates.
func TestPOAMDeploymentExceptions(t *testing.T) {
	s := deploymentFixture()
	_, p := exportPOAM(t, s)
	var items []oscal.POAMItem
	for _, it := range p.PoamItems {
		if slices.Contains(propValue(it.Props, "fair-item-kind"), "deployment-exception") {
			items = append(items, it)
		}
	}
	if len(items) != 2 || items[0].Title != "Deployment exception: kubernetes_version on cluster" ||
		items[1].Title != "Deployment exception: pod_hardening on fair/iam" {
		t.Fatalf("items %+v", items)
	}
	if !strings.Contains(items[0].Remarks, "re-check is unverified") || !strings.Contains(items[0].Description, "a renewal") {
		t.Errorf("expired item: %q %q", items[0].Remarks, items[0].Description)
	}
	if !strings.Contains(items[1].Description, "Ops Olga") || propValue(items[1].Props, "fair-justification")[0] != "vendor image fix scheduled for Q1" {
		t.Errorf("install item: %q", items[1].Description)
	}
	// Related findings: the excepted findings, and the scanner's drift finding on fair/iam.
	if items[1].RelatedFindings == nil || len(*items[1].RelatedFindings) != 3 {
		t.Fatalf("related %+v", items[1].RelatedFindings)
	}
	have := map[string]bool{}
	for _, f := range *p.Findings {
		have[f.UUID] = true
	}
	for _, rf := range *items[1].RelatedFindings {
		if !have[rf.FindingUuid] {
			t.Errorf("related finding %s not in the POA&M", rf.FindingUuid)
		}
	}
	// Only deployment exceptions open: still a POA&M.
	only := ExportSnapshot{AsOf: s.AsOf, Profile: s.Profile, DeploymentMode: s.DeploymentMode, K8sAccess: s.K8sAccess,
		DeploymentExceptions: s.DeploymentExceptions}
	if _, err := ExportPOAM(only); err != nil {
		t.Fatal(err)
	}
	only.DeploymentExceptions = nil
	if _, err := ExportPOAM(only); !errors.Is(err, ErrNoPOAMItems) {
		t.Fatalf("nothing open: %v", err)
	}
}

func TestDeploymentExceptionOpen(t *testing.T) {
	for _, c := range []struct {
		state, recheck string
		open           bool
	}{
		{"active", "", true}, {"expired", RecheckPending, true}, {"expired", RecheckFailing, true}, {"expired", RecheckUnverified, true},
		{"expired", RecheckPassed, false}, {"renewed", "", false}, {"superseded", "", false},
	} {
		if got := (DeploymentException{State: c.state, Recheck: c.recheck}).Open(); got != c.open {
			t.Errorf("%s/%s: %v", c.state, c.recheck, got)
		}
	}
}
