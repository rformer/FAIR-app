package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/profilepkg"
)

// licenseCmd issues and checks licences (F-014 T-20, design §3.9,
// ADR-021). Issuing is three steps, so the signature is made by the same
// signer as every other release artifact (`releasegen sign -any`, with the
// licence key's PEM file in tests or the licence key in KMS):
//
//	releasegen license build -license-id ID -customer-id ID -customer-name NAME
//	    -installation UUID -modes self-hosted[,air-gapped] -not-before T
//	    -not-after T -updates-until DATE [-issued-at T] [-named-users N] -out FILE
//	    the licence's canonical bytes (instants as 2006-01-02T15:04:05Z,
//	    the date as 2006-01-02; -issued-at defaults to now).
//	releasegen sign -any (-kms alias/fair-license -region R | -key FILE) -in FILE
//	    FILE.sig, as for any release artifact.
//	releasegen license file -in FILE -pub PUB -out LICENSE
//	    the licence file (fair.license-file.v1): FILE with FILE.sig, whose
//	    signature is checked with PUB (the licence key's public half,
//	    `releasegen public -kms alias/fair-license`) first.
//	releasegen license key -pub PUB -issued-until T [-keys internal/license/keys/keys.json]
//	    ships a licence public key: adds it to the keys the release embeds
//	    (rotation adds a key and keeps the old one; a key already shipped
//	    is refused).
//	releasegen license verify -in LICENSE -mode MODE [-installation UUID] [-keys FILE]
//	    verifies a licence file as the platform does, with the embedded keys
//	    or a keys file.
//	releasegen license saas -terms FILE [-issued-at T] [-check] -out FILE
//	    a SaaS instance's licence from its terms file (F-014 T-34, design
//	    §3.18; fair.saas-license-terms.v1): mode saas, the instance's
//	    installation identifier, valid from the issue instant to the term's
//	    end; -check only validates the terms (CI).
//	releasegen license saas-id -instance NAME
//	    prints a SaaS instance's installation identifier.
func licenseCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: releasegen license build | file | key | verify | saas | saas-id")
	}
	fs := flag.NewFlagSet("license "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "build":
		id := fs.String("license-id", "", "the licence identifier")
		customerID := fs.String("customer-id", "", "the customer's identifier")
		customerName := fs.String("customer-name", "", "the customer's name")
		installation := fs.String("installation", "", "the installation identifier (a UUID; new for a first licence)")
		modes := fs.String("modes", "", "permitted deployment modes, comma-separated: saas, self-hosted, air-gapped")
		issuedAt := fs.String("issued-at", "", "issue instant (default now)")
		notBefore := fs.String("not-before", "", "start instant")
		notAfter := fs.String("not-after", "", "end instant")
		updatesUntil := fs.String("updates-until", "", "last day of the update entitlement")
		namedUsers := fs.Int("named-users", 0, "named users (shown, never enforced; 0: none)")
		out := fs.String("out", "", "output file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("license build: -out is required")
		}
		if *issuedAt == "" {
			*issuedAt = time.Now().UTC().Truncate(time.Second).Format(license.TimeLayout)
		}
		l := &license.License{
			Format:         license.Format,
			LicenseID:      *id,
			Customer:       license.Customer{ID: *customerID, Name: *customerName},
			InstallationID: *installation,
			Modes:          splitList(*modes),
			IssuedAt:       *issuedAt,
			NotBefore:      *notBefore,
			NotAfter:       *notAfter,
			UpdatesUntil:   *updatesUntil,
		}
		if *namedUsers != 0 {
			l.NamedUsers = namedUsers
		}
		if err := l.Validate(); err != nil {
			return fmt.Errorf("license build: %w", err)
		}
		b, err := license.Encode(l)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, b, 0o644) // #nosec G306 G703 -- a licence is not secret; the operator's path
	case "file":
		in := fs.String("in", "", "the licence (license build's output); FILE.sig beside it")
		pubFile := fs.String("pub", "", "the licence key's public half (PEM)")
		out := fs.String("out", "", "the licence file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		b, err := os.ReadFile(*in) // #nosec G304 G703 -- operator input
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(*in + ".sig") // #nosec G304 G703 -- operator input
		if err != nil {
			return err
		}
		pub, err := profilepkg.LoadPublicKey(*pubFile)
		if err != nil {
			return err
		}
		f, err := license.Assemble(b, sig, pub)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, f, 0o644) // #nosec G306 G703 -- a licence is not secret; the operator's path
	case "key":
		pubFile := fs.String("pub", "", "the licence key's public half (PEM)")
		until := fs.String("issued-until", "", "the last issue instant the key verifies")
		keys := fs.String("keys", license.KeysFile, "the keys file the release embeds")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		pub, err := profilepkg.LoadPublicKey(*pubFile)
		if err != nil {
			return err
		}
		t, err := time.Parse(license.TimeLayout, *until)
		if err != nil {
			return fmt.Errorf("license key: -issued-until as %s: %w", license.TimeLayout, err)
		}
		e, err := license.Entry(pub, t)
		if err != nil {
			return err
		}
		doc, err := os.ReadFile(*keys) // #nosec G304 G703 -- the repository's keys file
		if err != nil {
			return err
		}
		b, err := license.AddKey(doc, e)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*keys, b, 0o644); err != nil { // #nosec G306 G703 -- public keys in the repository
			return err
		}
		fmt.Fprintf(os.Stderr, "licence key %s added, valid for licences issued until %s\n", e.KeyID, e.IssuedUntil)
		return nil
	case "verify":
		in := fs.String("in", "", "the licence file")
		mode := fs.String("mode", "", "the deployment mode")
		installation := fs.String("installation", "", "the installation identifier (\"\": a first licence)")
		keys := fs.String("keys", "", "a keys file (\"\": the keys this build embeds)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		v, err := license.NewVerifier()
		if err != nil {
			return err
		}
		if *keys != "" {
			b, err := os.ReadFile(*keys) // #nosec G304 G703 -- operator input
			if err != nil {
				return err
			}
			if v.Keys, err = license.ParseKeys(b); err != nil {
				return err
			}
		}
		b, err := os.ReadFile(*in) // #nosec G304 G703 -- operator input
		if err != nil {
			return err
		}
		got, err := v.Verify(b, license.Expect{InstallationID: *installation, Mode: *mode})
		if err != nil {
			return err
		}
		l := got.License
		fmt.Fprintf(os.Stderr, "licence %s for installation %s (%s): %s to %s, updates until %s, key %s, verified\n",
			l.LicenseID, l.InstallationID, strings.Join(l.Modes, ", "), l.NotBefore, l.NotAfter, l.UpdatesUntil, got.KeyID)
		return nil
	case "saas":
		termsFile := fs.String("terms", "", "the instance's terms (infra/instances/<instance>.license.json)")
		issuedAt := fs.String("issued-at", "", "issue instant (default now)")
		check := fs.Bool("check", false, "only validate the terms")
		out := fs.String("out", "", "output file (the licence's canonical bytes, to sign)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		b, err := os.ReadFile(*termsFile) // #nosec G304 G703 -- the repository's terms file
		if err != nil {
			return err
		}
		terms, err := license.ParseTerms(b)
		if err != nil {
			return fmt.Errorf("%s: %w", *termsFile, err)
		}
		if *check {
			return nil
		}
		if *out == "" {
			return errors.New("license saas: -out is required")
		}
		at := time.Now().UTC()
		if *issuedAt != "" {
			if at, err = time.Parse(license.TimeLayout, *issuedAt); err != nil {
				return fmt.Errorf("license saas: -issued-at as %s: %w", license.TimeLayout, err)
			}
		}
		l, err := terms.License(at)
		if err != nil {
			return fmt.Errorf("%s: %w", *termsFile, err)
		}
		c, err := license.Encode(l)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "licence %s for %s (installation %s) until %s\n", l.LicenseID, terms.Instance, l.InstallationID, l.NotAfter)
		return os.WriteFile(*out, c, 0o644) // #nosec G306 G703 -- a licence is not secret; the operator's path
	case "saas-id":
		instance := fs.String("instance", "", "the instance id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		id, err := license.SaaSInstallationID(*instance)
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	default:
		return fmt.Errorf("unknown license command %q", args[0])
	}
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
