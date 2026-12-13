package preflight

import (
	"bytes"
	"fmt"
	"strings"
)

// The preflight checks reference (F-014 T-31; AC-52; design §3.15):
// docs/install/preflight-checks.md is Reference's output, one section per
// check of the registry with its identifier as the anchor.
// TestPreflightChecksDocumented holds the committed file equal to it and
// every section to a check; FAIR_UPDATE_GOLDEN=1 rewrites it.

// ReferenceFile is the reference's path in the repository.
const ReferenceFile = "docs/install/preflight-checks.md"

// floorRules say which findings of a check are on the hard floor (design
// §3.7), as HardFloor classifies them: an entry for exactly the checks
// with a floor function.
var floorRules = map[string]string{
	"tls_endpoints":     "A finding is on the hard floor when the endpoint speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1. Other findings (suites, certificate expiry, verification) are above it.",
	"node_fips":         "Every finding is on the hard floor under a FedRAMP- or CMMC-derived profile, and under a profile this release does not know. Under other profiles the findings are above it.",
	"plaintext_secrets": "A finding is on the hard floor when a value holds key material or a secret in plaintext. The low finding for a value not delivered by the secrets store is above it.",
	"postgres_tls":      "A finding is on the hard floor when PostgreSQL speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1. Other findings (suites, certificate, a session accepted without TLS) are above it.",
	"postgres_fips":     "A finding is on the hard floor when PostgreSQL is not in FIPS mode under a FedRAMP- or CMMC-derived profile, or under a profile this release does not know.",
	"postgres_roles":    "A finding is on the hard floor when a platform role is a superuser or has BYPASSRLS. Other role findings are above it.",
	"keystore_access":   "A finding is on the hard floor when a credential file the decisions name, or a mounted key file, is readable by other users.",
	"audit_store":       "A finding is on the hard floor when the store's endpoint speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1, or when the audit bucket has no Object Lock.",
	"nats_tls":          "A finding is on the hard floor when NATS speaks plaintext, completes no TLS 1.2 or later handshake, or accepts TLS 1.0 or 1.1. Other findings are above it.",
}

// beforeInstallRules say which findings of a check are reported not
// assessed before install (design §3.7, "What the release itself
// creates"): an entry for exactly the checks with a pending function.
var beforeInstallRules = map[string]string{
	"tls_endpoints": "In an install or a standalone check, an endpoint of the release's own Services or ingress that is not served yet is reported not assessed. An endpoint that already exists is probed.",
	"node_fips":     "When the release deploys fips-probe, a node without a probe pod yet is reported not assessed. A node FIPS attestation still counts.",
	"secret_store":  "The bundled OpenBao, which the release creates, is reported not assessed before install.",
}

// depsBeforeInstall is every dependency check's rule: bundled
// dependencies (and what fairctl provisions in them) do not exist before
// install.
const depsBeforeInstall = "Bundled dependencies, the platform roles fairctl creates and the buckets it may create do not exist before install: their findings are reported not assessed. An upgrade assesses them."

// Reference returns the preflight checks reference (Markdown).
func Reference() []byte {
	var b bytes.Buffer
	cs := Checks()
	b.WriteString(`# Preflight checks reference

This page lists every check ` + "`fairctl preflight`" + ` runs, by its identifier. It is generated from the release's check registry, so it matches the checks this release runs. Do not edit it by hand: run ` + "`FAIR_UPDATE_GOLDEN=1 go test -run TestPreflightChecksDocumented ./internal/preflight/`" + `.

How to read an entry:
- **Runs in** says whether the drift scanner also runs the check after install. Those checks use the same code before and after install, so preflight and the Posture page report the same findings.
- **Modes** are the deployment modes the check runs in.
- **Reads** says what the check connects to. Dependency checks run only when the run has the decisions file's dependencies (` + "`fairctl preflight -decisions`" + ` always gives them).
- **Hard floor** says which findings refuse the install with no override, in every mode. Any other failed finding refuses unless you override it by check and subject with a reason. An override becomes a deployment exception that expires (see the [install guide](installing.md#overrides)). SaaS takes no overrides.
- **Before install** says which findings are reported "not assessed" in an install or a standalone check because the release itself creates what they look at. They never pass and never refuse; the in-cluster preflight hook and the first drift run assess them.
- **Remediation** is what the report prints for a failed finding.

The report format is [fair.preflight-report.v1](../formats/fair-preflight-report-v1.md).

## Summary

| Check | What it checks | Runs in | Hard floor |
|---|---|---|---|
`)
	for _, c := range cs {
		floor := "No"
		if c.FloorRule != "" {
			floor = "Some findings"
		}
		fmt.Fprintf(&b, "| [`%s`](#%s) | %s | %s | %s |\n", c.ID, c.Anchor, c.Title, runsIn(c), floor)
	}
	section := func(title string, drift bool) {
		fmt.Fprintf(&b, "\n## %s\n", title)
		for _, c := range cs {
			if (c.Source == SourceDrift) != drift {
				continue
			}
			fmt.Fprintf(&b, "\n### `%s`\n\n%s.\n\n", c.ID, c.Title)
			fmt.Fprintf(&b, "- **Runs in:** %s.\n", runsIn(c))
			fmt.Fprintf(&b, "- **Modes:** %s.\n", modesOf(c))
			fmt.Fprintf(&b, "- **Reads:** %s.\n", readsOf(c))
			fmt.Fprintf(&b, "- **Controls:** %s.\n", strings.Join(c.Controls, ", "))
			if c.FloorRule != "" {
				fmt.Fprintf(&b, "- **Hard floor:** %s\n", c.FloorRule)
			} else {
				b.WriteString("- **Hard floor:** None of its findings. A failed finding refuses unless overridden (never in SaaS).\n")
			}
			if c.BeforeInstall != "" {
				fmt.Fprintf(&b, "- **Before install:** %s\n", c.BeforeInstall)
			} else {
				b.WriteString("- **Before install:** Assessed.\n")
			}
			fmt.Fprintf(&b, "- **Remediation:** %s\n", c.Remediation)
		}
	}
	section("Checks shared with the drift scanner", true)
	section("Preflight-only checks", false)
	return b.Bytes()
}

func runsIn(c Check) string {
	if c.Source == SourceDrift {
		return "Preflight and the drift scanner"
	}
	return "Preflight only"
}

func modesOf(c Check) string {
	if len(c.Modes) == 0 {
		return "Every mode"
	}
	return strings.Join(c.Modes, ", ") + " only"
}

func readsOf(c Check) string {
	switch {
	case c.Source == SourceDrift:
		return "The cluster, with the release's objects as they will be applied"
	case c.deps:
		return "The dependencies the decisions file names, read only"
	}
	return "The cluster, read only"
}
