package license_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/license"
)

// TestSTRIDEF014License: design §7, "S, E: a forged, altered or other
// installation's licence is accepted" (the gate's half, "or the licence
// disables a control", is TestLicenseNeverGatesSecurity, T-22). A licence
// is accepted only when a key this release ships, valid for the licence's
// issue time, signed exactly what is verified, for this installation and
// mode, and its start is reached.
func TestSTRIDEF014License(t *testing.T) {
	vendor, attacker := newKey(t), newKey(t)
	cutoff := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	retired := newKey(t) // rotated out: verifies only licences issued before cutoff
	keys := keyring(t, map[*ecdsa.PrivateKey]time.Time{vendor: now.AddDate(2, 0, 0), retired: cutoff})
	v := verifier(keys)
	vendorID, _ := license.KeyID(&vendor.PublicKey)
	attackerID, _ := license.KeyID(&attacker.PublicKey)

	t.Run("forgery: a licence signed by a key the release does not ship", func(t *testing.T) {
		_, err := v.Verify(issue(t, attacker, sample()), selfHosted)
		wantRefused(t, err, license.ReasonUnknownKey)
	})
	t.Run("key substitution: another key's signature under the shipped key's id", func(t *testing.T) {
		f := edit(t, issue(t, attacker, sample()), func(m map[string]any) { m["key_id"] = vendorID })
		_, err := v.Verify(f, selfHosted)
		wantRefused(t, err, license.ReasonSignature)
	})
	t.Run("key substitution: a keys entry whose id is not its key's", func(t *testing.T) {
		e, err := license.Entry(&attacker.PublicKey, now.AddDate(1, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		e.KeyID = vendorID
		b, _ := json.Marshal(license.KeysDoc{Format: license.KeysFormat, Keys: []license.KeyEntry{e}})
		if _, err := license.ParseKeys(b); err == nil {
			t.Error("a keys document naming the vendor's id with the attacker's key parsed")
		}
	})
	t.Run("tampering: every field of a signed licence is covered", func(t *testing.T) {
		file := issue(t, vendor, sample())
		for _, field := range []string{"format", "license_id", "customer", "installation_id", "modes", "issued_at", "not_before", "not_after", "updates_until", "named_users"} {
			altered := edit(t, file, func(m map[string]any) {
				l := m["license"].(map[string]any)
				switch field {
				case "customer":
					l[field] = map[string]any{"id": "acme2", "name": "Acme Insurance Holdings"}
				case "modes":
					l[field] = []string{"saas", "self-hosted", "air-gapped"}
				case "named_users":
					l[field] = 100000
				case "installation_id":
					l[field] = install2
				case "updates_until":
					l[field] = "2099-12-31"
				case "format", "license_id":
					l[field] = l[field].(string) + "x"
				default:
					l[field] = "2026-12-01T00:00:00Z"
				}
			})
			_, err := v.Verify(altered, license.Expect{Mode: license.ModeSelfHosted})
			if license.ReasonOf(err) != license.ReasonSignature {
				t.Errorf("%s altered: %v; want a signature refusal", field, err)
			}
		}
	})
	t.Run("replay on another installation", func(t *testing.T) {
		_, err := v.Verify(issue(t, vendor, sample()), license.Expect{InstallationID: install2, Mode: license.ModeSelfHosted})
		wantRefused(t, err, license.ReasonOtherInstallation)
	})
	t.Run("replay in another deployment mode", func(t *testing.T) {
		_, err := v.Verify(issue(t, vendor, sample()), license.Expect{InstallationID: install1, Mode: license.ModeSaaS})
		wantRefused(t, err, license.ReasonModeNotPermitted)
	})
	t.Run("a rotated-out key cannot issue new licences", func(t *testing.T) {
		l := sample()
		l.IssuedAt = "2027-02-15T00:00:00Z"
		l.NotBefore = "2027-01-01T00:00:00Z" // backdating the start does not help
		_, err := v.Verify(issue(t, retired, l), selfHosted)
		wantRefused(t, err, license.ReasonKeyNotValid)
	})
	t.Run("a licence before its start: a clock behind not_before", func(t *testing.T) {
		behind := &license.Verifier{Keys: keys, Now: func() time.Time { return time.Date(2027, 1, 14, 23, 59, 59, 0, time.UTC) }}
		_, err := behind.Verify(issue(t, vendor, sample()), selfHosted)
		wantRefused(t, err, license.ReasonNotYetValid)
	})
	t.Run("a dedicated licence key: only its own signer, never the release signer", func(t *testing.T) {
		// The mitigation's infrastructure half: infra/modules/license-signing's
		// plan tests (scripts/infra-check.sh, CI job infra) and the shared
		// root's separation from the release key.
		for file, runs := range map[string][]string{
			"../../infra/modules/license-signing/tests/license_signing.tftest.hcl": {"an_ecdsa_p256_signing_key", "only_the_license_signer_signs",
				"the_signer_role_trusts_only_the_issuing_workflow_in_the_licensing_environment", "the_signer_role_may_only_sign_with_this_key",
				"admin_role_policy_never_signs"},
			"../../infra/shared/tests/shared.tftest.hcl":  {"a_separate_license_key_and_signer"},
			"../../infra/github/tests/ruleset.tftest.hcl": {"licences_need_an_approval"},
		} {
			b, err := os.ReadFile(file) // #nosec G304 -- a test file
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range runs {
				if !strings.Contains(string(b), "run \""+r+"\" {") {
					t.Errorf("%s has no run %q", file, r)
				}
			}
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		f := edit(t, issue(t, vendor, sample()), func(m map[string]any) { m["signature"] = ""; m["key_id"] = attackerID })
		_, err := v.Verify(f, selfHosted)
		wantRefused(t, err, license.ReasonUnsigned)
	})
}

// Nothing in the licence's verification reaches a network (F-014-AC-22:
// never contact the vendor): the package uses the standard library and
// internal/releaseverify alone, and none of the standard network clients.
func TestLicenseNoNetwork(t *testing.T) {
	g, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command to inspect the build with")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, g, "list", "-deps", "-f", "{{if .Standard}}std {{end}}{{.ImportPath}}", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	// crypto/x509 brings net, net/url and net/netip (address types); no
	// client or server comes with them.
	forbidden := regexp.MustCompile(`^(net/http|net/rpc|net/smtp|net/mail|crypto/tls|os/exec|plugin|log/syslog)(/|$)`)
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if pkg, ok := strings.CutPrefix(l, "std "); ok {
			n++
			if forbidden.MatchString(pkg) {
				t.Errorf("depends on %s", pkg)
			}
			continue
		}
		if l != "github.com/rformer/fair-app/internal/license" && l != "github.com/rformer/fair-app/internal/releaseverify" {
			t.Errorf("depends on %s, outside the standard library", l)
		}
	}
	if n == 0 {
		t.Fatal("go list listed no standard packages (the check would prove nothing)")
	}
}
