package preflight

import (
	"encoding/json"
	"errors"
	"testing"
)

// overrideReport is a report with one finding on the hard floor, one above
// it and one not assessed, as Run builds them, with every finding named by
// an override.
func overrideReport(mode string, floorFixed bool) *Report {
	f := func(subject string, floor, pending bool) Finding {
		return Finding{Subject: subject, Severity: "high", Controls: []string{"CM-7"}, Detail: json.RawMessage(`{"problems":["x"]}`),
			Remediation: "fix it", HardFloor: floor, NotAssessed: pending}
	}
	r := &Report{Format: Format, Release: "1.2.3", Purpose: PurposeInstall, Mode: mode, Profile: "enterprise-baseline",
		Started: "2026-11-28T10:00:00Z", Finished: "2026-11-28T10:01:00Z", Checks: []CheckResult{
			{ID: "pod_hardening", Source: SourceDrift, Result: ResultFailed, Findings: []Finding{f("workload/fair-platform/Deployment/iam", false, false)}},
			{ID: "tls_endpoints", Source: SourceDrift, Result: ResultFailed, Findings: []Finding{f("endpoint/iam.fair-platform.svc:443", false, true)}},
			{ID: "kubernetes_version", Source: SourcePreflight, Result: ResultFailed, Findings: []Finding{f("cluster", false, false)}},
		}}
	ovs := []Override{
		{Check: "pod_hardening", Subject: "workload/fair-platform/Deployment/iam", Reason: "vendor image fix in Q1"},
		{Check: "kubernetes_version", Subject: "cluster", Reason: "upgrade window booked"},
		{Check: "tls_endpoints", Subject: "endpoint/iam.fair-platform.svc:443", Reason: "not yet served"},
	}
	if !floorFixed {
		r.Checks = append(r.Checks, CheckResult{ID: "plaintext_secrets", Source: SourceDrift, Result: ResultFailed,
			Findings: []Finding{f("workload/fair-platform/Deployment/risk", true, false)}})
		ovs = append(ovs, Override{Check: "plaintext_secrets", Subject: "workload/fair-platform/Deployment/risk", Reason: "later"})
	}
	r.applyOverrides(ovs)
	return r
}

// AC-19, AC-20 (design §3.7, §3.8): only overrides that applied, above the
// hard floor and outside SaaS, become deployment exceptions; a finding on
// the floor refuses the run, so nothing is recorded.
func TestDeploymentExceptionsFromReport(t *testing.T) {
	r := overrideReport(ModeSelfHosted, true)
	if r.Result != PassedWithOverrides {
		t.Fatalf("result %s %+v", r.Result, r.Overrides)
	}
	des, err := r.DeploymentExceptions()
	if err != nil || len(des) != 2 {
		t.Fatalf("%+v %v", des, err)
	}
	if des[0].Check != "pod_hardening" || des[0].Source != SourceDrift || des[0].Reason != "vendor image fix in Q1" ||
		des[1].Check != "kubernetes_version" || des[1].Source != SourcePreflight || des[1].Subject != "cluster" {
		t.Fatalf("%+v", des)
	}
	var f map[string]any
	if err := json.Unmarshal(des[0].Finding, &f); err != nil || f["hard_floor"] != false || f["overridden"] != true ||
		f["subject"] != "workload/fair-platform/Deployment/iam" {
		t.Fatalf("finding %s %v", des[0].Finding, err)
	}

	// The hard floor refuses the run: nothing to record.
	if r := overrideReport(ModeSelfHosted, false); r.Result != Refused {
		t.Fatalf("floor: %s", r.Result)
	} else if _, err := r.DeploymentExceptions(); !errors.Is(err, ErrNoOverrides) {
		t.Fatalf("floor: %v", err)
	}
	// SaaS takes no override at all.
	if r := overrideReport(ModeSaaS, true); r.Result != Refused {
		t.Fatalf("saas: %s", r.Result)
	} else if _, err := r.DeploymentExceptions(); err == nil {
		t.Fatal("saas: exceptions")
	}
	// A report whose overridden finding claims the floor is refused here
	// too (the database refuses it as well).
	r = overrideReport(ModeSelfHosted, true)
	r.Checks[0].Findings[0].HardFloor = true
	if _, err := r.DeploymentExceptions(); err == nil {
		t.Fatal("an overridden finding on the floor became an exception")
	}
	if _, err := RecordDeploymentExceptions(t.Context(), nil, nil, "Ops Olga", overrideReport(ModeSelfHosted, true)); err == nil {
		t.Fatal("recorded without the run's record")
	}
}
