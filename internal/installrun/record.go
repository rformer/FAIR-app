package installrun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/authn"
	"github.com/rformer/fair-app/internal/authn/breakglass"
	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/keys"
	"github.com/rformer/fair-app/internal/migrate/shipped"
	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/risk"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/settings"
)

// release is the verified release's version ("" before step 1).
func (r *Run) release() string {
	if r.Facts.Release == nil {
		return ""
	}
	return r.Facts.Release.Release
}

// IDPClientSecretPath is where the iam service reads the first OIDC IdP's
// client secret (the decisions' idp.client_secret_file, or the bundled
// Keycloak's generated client secret), delivered by the credentials step
// into iam's secrets directory (T-18b). iam.idp.metadata names the path,
// never the secret.
const IDPClientSecretPath = keys.MountRoot + "/" + keys.SecretsDir + "/idp-client-secret"

// The parts of step 5 after the database roles (design §3.4, "Migrations
// and records before the chart", decided 2026-12-03; F-014 T-18d), and of
// step 8, in order, each committed on its own and each idempotent (an
// interrupted step runs again from its first part). Step 5's records come
// before the chart so that every service starts during step 7.
const (
	PartMigrate      = "database:migrate"      // the release's migrations and content, as app_migrator (internal/migrate)
	PartInstallation = "database:installation" // install.begin_install (mode, release record), then the licence (install.install_license)
	PartMode         = "database:mode"         // posture.set_deployment_mode
	PartMACKey       = "database:mac_key"      // dbbootstrap.InstallMACKey
	PartSeed         = "database:seed"         // posture seed
	PartCurrency     = "record:currency"       // risk currency
	PartIdentity     = "record:identity"       // the first IdP and Platform Admin
	PartScanner      = "record:scanner"        // Kubernetes-access consent
	PartAttestations = "record:attestations"   // node FIPS and storage-class attestations on the cluster
	PartBreakGlass   = "record:break_glass"    // break-glass, when chosen
	PartDecisions    = "record:decisions"      // install.record_decision
	PartPreflight    = "record:preflight"      // preflight runs and deployment exceptions
)

// BootstrapParts lists step 5's parts after the roles, in order.
func BootstrapParts() []string {
	return []string{PartMigrate, PartInstallation, PartMode, PartMACKey, PartSeed}
}

// RecordParts lists step 8's parts in order.
func RecordParts() []string {
	return []string{PartCurrency, PartIdentity, PartScanner, PartAttestations, PartBreakGlass, PartDecisions, PartPreflight}
}

// recordPart is one committed part of step 5 or 8.
type recordPart struct {
	name string
	run  func(ctx context.Context, conn *pgx.Conn, em audit.Emitter, r *Run) error
}

// runParts connects as app_migrator and runs the parts in order, each
// followed by its interruption point. Events of the Go code (db.migrated,
// posture.seeded, risk.currency_set, the consent) are recorded in the
// trail as fair_owner in each part's transaction.
func runParts(ctx context.Context, r *Run, parts []recordPart, prefix string) error {
	if r.DB == nil {
		return fmt.Errorf("the database connection (provisioning): %w", ErrNotAvailable)
	}
	conn, err := r.DB.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	cat, err := audit.DefaultCatalog()
	if err != nil {
		return err
	}
	em := audit.WithTrail(audit.Validating{Next: audit.NewMemory(), Catalog: cat}, audit.Trail{DB: conn, Role: "fair_owner"})
	for _, p := range parts {
		if err := p.run(ctx, conn, em, r); err != nil {
			return fmt.Errorf("%s: %w", strings.TrimPrefix(p.name, prefix), err)
		}
		if err := r.point(p.name); err != nil {
			return err
		}
	}
	return nil
}

// Bootstrap is the end of install step 5, once the database roles exist
// (design §3.4, decided 2026-12-03; F-014 T-18d): the release's migrations
// and content applied as app_migrator (the chart's iam-migrate hook then
// finds nothing to do), the installation recorded with its licence, the
// deployment mode, the posture MAC key and the seed, so that every service
// starts healthy during step 7's helm install.
func Bootstrap(ctx context.Context, r *Run) error {
	return runParts(ctx, r, []recordPart{
		{PartMigrate, recordMigrations},
		{PartInstallation, recordInstallation},
		{PartMode, recordMode},
		{PartMACKey, recordMACKey},
		{PartSeed, recordSeed},
	}, "database:")
}

// recordMigrations applies the release's migrations and content (Run.Migrate,
// by default the build's: shipped.Run) and records db.migrated.
func recordMigrations(ctx context.Context, conn *pgx.Conn, em audit.Emitter, r *Run) error {
	run := r.Migrate
	if run == nil {
		run = shipped.Run
	}
	res, err := run(ctx, conn)
	if err != nil {
		return err
	}
	if len(res.Applied) > 0 {
		r.say("database migrated: %d migrations applied, permission catalog version %d", len(res.Applied), res.Sync.Version)
	}
	return em.Emit(ctx, shipped.Event(res, r.actor()))
}

// Record is step 8 (design §3.4, §3.6): the currency, the first IdP and
// Platform Admin, scanner consent, FIPS evidence and attestations,
// break-glass, the decisions, the preflight runs and deployment exceptions
// (the installation, mode, MAC key and seed are step 5's: Bootstrap).
type Record struct{}

// Run implements Step.
func (Record) Run(ctx context.Context, r *Run) error {
	return runParts(ctx, r, []recordPart{
		{PartCurrency, recordCurrency},
		{PartIdentity, recordIdentity},
		{PartScanner, recordScanner},
		{PartAttestations, recordAttestations},
		{PartBreakGlass, recordBreakGlass},
		{PartDecisions, recordDecisions},
		{PartPreflight, recordPreflightRuns},
	}, "record:")
}

// asOwner runs f in a transaction as fair_owner (the installer's role, as
// `iam migrate` and `risk currency set` take it).
func asOwner(ctx context.Context, conn *pgx.Conn, f func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
			return err
		}
		return f(tx)
	})
}

func recordInstallation(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	if r.Facts.Release == nil {
		return errors.New("no verified release is recorded (step verify)")
	}
	// F-014 T-21: the decisions' licence, verified offline; it gives the
	// installation its identifier and is recorded with it (step 5, after
	// the migrations: F-014 T-18d).
	lic, err := r.VerifyLicense(ctx)
	if err != nil {
		return err
	}
	rel := r.Facts.Release
	var id string
	if err := conn.QueryRow(ctx, "SELECT install.begin_install($1, $2, $3, $4, $5, $6, $7, $8)::text", lic.InstallationID, lic.CustomerID,
		r.Decisions.Mode, rel.Release, rel.ManifestDigest, nullable(rel.PackageDigest), nullable(rel.ComponentDefinitionDigest),
		r.operator()).Scan(&id); err != nil {
		return err
	}
	st, err := install.StoreAsOperator(ctx, conn, lic.Verified, r.operator(), "")
	if err != nil {
		return r.licenseRefused(err)
	}
	if st.Outcome != "unchanged" {
		r.say("licence %s %s (%s)", st.LicenseID, st.Outcome, st.State)
	}
	return r.AddFact(FactInstallation, Installation{InstallationID: lic.InstallationID, CustomerID: lic.CustomerID, ReleaseID: id})
}

func recordMode(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	return asOwner(ctx, conn, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT posture.set_deployment_mode($1)", r.Decisions.Mode)
		return err
	})
}

func recordMACKey(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	_, created, err := dbbootstrap.InstallMACKey(ctx, conn, r.now())
	if err == nil && created {
		r.say("posture MAC key installed")
	}
	return err
}

// recordSeed seeds the chosen profile once; a seed of the same profile is
// accepted (resume), another refused.
func recordSeed(ctx context.Context, conn *pgx.Conn, em audit.Emitter, r *Run) error {
	return asOwner(ctx, conn, func(tx pgx.Tx) error {
		var profile, version string
		err := tx.QueryRow(ctx, "SELECT profile_id, version FROM posture.seeded_profile()").Scan(&profile, &version)
		switch {
		case err == nil && profile == r.Decisions.Profile:
			return nil
		case err == nil:
			return fmt.Errorf("posture is seeded with %s, not %s", profile, r.Decisions.Profile)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		s, err := posture.SeedTx(ctx, tx, em, r.actor(), r.Decisions.Profile, "")
		if err == nil {
			r.say("posture seeded: %s %s (%d settings)", s.Profile, s.Version, s.Settings)
		}
		return err
	})
}

// recordCurrency sets the currency once; the same again is accepted,
// another refused (the decision is never replaced).
func recordCurrency(ctx context.Context, conn *pgx.Conn, em audit.Emitter, r *Run) error {
	var cur string
	if err := asOwner(ctx, conn, func(tx pgx.Tx) error {
		var err error
		cur, err = risk.Currency(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	switch cur {
	case r.Decisions.Currency:
		return nil
	case "":
		_, err := risk.SetCurrency(ctx, conn, em, r.Decisions.Currency, r.operator())
		return err
	default:
		return fmt.Errorf("the currency is %s, not %s", cur, r.Decisions.Currency)
	}
}

// IDP is the first identity provider as the decisions describe it.
func IDP(d *installer.Decisions) (authn.BootstrapIDP, error) {
	b := authn.BootstrapIDP{Kind: d.IDP.Kind, Name: d.IDP.Name, Domains: d.IDP.Domains, Operator: strings.TrimSpace(d.Operator)}
	switch d.IDP.Kind {
	case "saml":
		md, err := os.ReadFile(d.Path(d.IDP.MetadataFile)) // #nosec G304 -- the operator's decisions name the file
		if err != nil {
			return b, fmt.Errorf("idp.metadata_file: %w", err)
		}
		b.Metadata = md
	case "oidc":
		b.Issuer, b.ClientID, b.ClientSecretFile = d.IDP.Issuer, d.IDP.ClientID, IDPClientSecretPath
	case "keycloak":
		b.Issuer = "https://" + d.Hosts.Keycloak + "/realms/" + authn.KeycloakRealm
		b.ClientID, b.ClientSecretFile = authn.KeycloakClientID, IDPClientSecretPath
	}
	return b, nil
}

func recordIdentity(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	d := r.Decisions
	b, err := IDP(d)
	if err != nil {
		return err
	}
	return asOwner(ctx, conn, func(tx pgx.Tx) error {
		if _, err := authn.BootstrapIdentityProvider(ctx, tx, b); err != nil {
			return err
		}
		_, err := authn.BootstrapAdmin(ctx, tx, d.IDP.Name, d.Admin.Subject, d.Admin.Email, "", r.operator())
		return err
	})
}

// recordScanner records the Kubernetes-access decision once: a grant names
// this release's permission manifest; a decline is recorded with its
// reason.
func recordScanner(ctx context.Context, conn *pgx.Conn, em audit.Emitter, r *Run) error {
	want, reason := posture.AccessGranted, ""
	if r.Decisions.Scanner.Access == "decline" {
		want, reason = posture.AccessDeclined, "declined at install (decisions file of "+r.operator()+")"
	} else {
		cur, err := posture.CurrentAccessDigest()
		if err != nil {
			return err
		}
		if !strings.EqualFold(r.Decisions.Scanner.ManifestSHA256, cur) {
			return fmt.Errorf("scanner.manifest_sha256 is not this release's permission manifest (%s): review it again", cur)
		}
	}
	return asOwner(ctx, conn, func(tx pgx.Tx) error {
		st, err := posture.AccessStatusOf(ctx, tx)
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		_, err = posture.DecideK8sAccessTx(ctx, tx, em, want, reason, r.actor())
		return err
	})
}

// recordAttestations writes what the cluster carries: node FIPS mode
// attested by label (evidence attest), each storage class's encryption by
// annotation. The decisions record them too, attested, not verified.
func recordAttestations(ctx context.Context, _ *pgx.Conn, _ audit.Emitter, r *Run) error {
	d := r.Decisions
	if d.NodeFIPS.Evidence != "attest" && len(d.Attestations.StorageEncryption) == 0 {
		return nil
	}
	if r.Cluster == nil {
		return fmt.Errorf("cluster attestations (provisioning): %w", ErrNotAvailable)
	}
	if d.NodeFIPS.Evidence == "attest" {
		if err := r.Cluster.AttestNodeFIPS(ctx, d.NodeFIPS.Reason); err != nil {
			return err
		}
	}
	for _, c := range d.Attestations.StorageEncryption {
		if err := r.Cluster.AttestStorageClass(ctx, c.Class, c.Reason); err != nil {
			return err
		}
	}
	return nil
}

// recordBreakGlass enables break-glass when chosen, once: each holder's
// one-time enrollment code goes to a 0600 file in BreakGlassDir (written
// before the database commits, rewritten if it does not), never to the
// output, the log or the trail.
func recordBreakGlass(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	bg := r.Decisions.BreakGlass
	if !bg.Enabled {
		return nil
	}
	if r.BreakGlassDir == "" {
		return errors.New("no directory for the break-glass enrollment codes")
	}
	return asOwner(ctx, conn, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM iam.app_user WHERE source = 'breakglass')").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}
		// breakglass.enabled must be registered: F-001's definitions, as the
		// iam service registers them when it starts (never weakening).
		if err := (settings.DBRegistrar{DB: tx}).Register(ctx, "F-001", r.release(), settings.F001Defs()); err != nil {
			return fmt.Errorf("registering F-001's settings: %w", err)
		}
		type holder struct {
			Email string `json:"email"`
			Name  string `json:"name"`
		}
		var hs []holder
		var hashes [][]byte
		if err := os.MkdirAll(r.BreakGlassDir, 0o700); err != nil {
			return err
		}
		for i, email := range bg.Holders {
			code, sum, err := breakglass.NewEnrollmentCode()
			if err != nil {
				return err
			}
			p := filepath.Join(r.BreakGlassDir, fmt.Sprintf("%d-%s.code", i+1, email))
			if err := os.WriteFile(p, []byte("holder: "+email+"\nvalid: 24 hours from install\ncode: "+code+"\n"), 0o600); err != nil {
				return err
			}
			hs, hashes = append(hs, holder{Email: email, Name: email}), append(hashes, sum)
		}
		doc, err := json.Marshal(hs)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT iam.breakglass_install_enable($1, $2, $3)", doc, hashes, bg.Reason); err != nil {
			return err
		}
		r.say("break-glass enabled; enrollment codes written to %s (one 0600 file per holder; hand them over out of band)", r.BreakGlassDir)
		return nil
	})
}

// Decision is one install.decision row.
type Decision struct {
	Key      string `json:"key"`
	Value    any    `json:"value"`
	Attested bool   `json:"attested"`
	Reason   string `json:"reason,omitempty"`
}

// Decisions are the decisions recorded at install (AC-09): every choice
// and attestation of the decisions file but credentials' paths and the
// overrides (deployment exceptions).
func Decisions(d *installer.Decisions) []Decision {
	bundled := func(b bool) string {
		if b {
			return "bundled"
		}
		return "brought"
	}
	out := []Decision{
		{Key: "mode", Value: d.Mode},
		{Key: "profile", Value: d.Profile},
		{Key: "currency", Value: d.Currency},
		{Key: "idp", Value: idpDecision(d)},
		{Key: "admin", Value: map[string]any{"email": d.Admin.Email, "subject": d.Admin.Subject}},
		{Key: "scanner", Value: map[string]any{"access": d.Scanner.Access, "manifest_sha256": d.Scanner.ManifestSHA256}},
	}
	if d.NodeFIPS.Evidence == "attest" {
		out = append(out, Decision{Key: "node_fips", Value: map[string]any{"evidence": "attest"}, Attested: true, Reason: d.NodeFIPS.Reason})
	} else {
		out = append(out, Decision{Key: "node_fips", Value: map[string]any{"evidence": d.NodeFIPS.Evidence}})
	}
	a := d.Attestations
	for key, at := range map[string]*installer.Attestation{"attestation.pod_security": a.PodSecurity,
		"attestation.secrets_encryption": a.SecretsEncryption, "attestation.postgres_fips": a.PostgresFIPS} {
		if at != nil {
			out = append(out, Decision{Key: key, Value: true, Attested: true, Reason: at.Reason})
		}
	}
	for _, c := range a.StorageEncryption {
		out = append(out, Decision{Key: "attestation.storage_encryption." + c.Class, Value: map[string]any{"class": c.Class}, Attested: true,
			Reason: c.Reason})
	}
	holders := d.BreakGlass.Holders
	if holders == nil {
		holders = []string{}
	}
	out = append(out,
		Decision{Key: "break_glass", Value: map[string]any{"enabled": d.BreakGlass.Enabled, "holders": holders}, Reason: d.BreakGlass.Reason},
		Decision{Key: "key_store", Value: map[string]any{"kind": d.KeyStore.Kind, "address": d.KeyStore.Address}},
		Decision{Key: "tls", Value: map[string]any{"issuer": d.TLS.Issuer, "cert_manager_issuer": d.TLS.CertManagerIssuer}},
		Decision{Key: "dependencies", Value: map[string]any{"postgres": bundled(d.Dependencies.Postgres.Bundled),
			"nats": bundled(d.Dependencies.NATS.Bundled), "object_store": bundled(d.Dependencies.ObjectStore.Bundled),
			"keycloak": bundled(d.Dependencies.Keycloak.Bundled), "openbao": bundled(d.Dependencies.OpenBao.Bundled),
			"collector": bundled(d.Dependencies.Collector.Bundled)}},
		Decision{Key: "sizes", Value: map[string]any{"audit_storage_quota": d.Sizes.AuditStorageQuota, "replicas": replicas(d.Sizes.Replicas)}},
		Decision{Key: "hosts", Value: map[string]any{"platform": d.Hosts.Platform, "ingress": d.Hosts.Ingress, "keycloak": d.Hosts.Keycloak,
			"ingress_cidr": d.Hosts.IngressCIDR, "api_server_cidr": d.Hosts.APIServerCIDR}},
		Decision{Key: "registry", Value: d.Registry},
	)
	if u := d.Dependencies.OpenBao.Unseal; d.Dependencies.OpenBao.Bundled && u != nil {
		// How the bundled OpenBao is unsealed (F-014 T-18c): the method and
		// the shares' numbers, never a custodian path or a share.
		sh := u.KeyShares()
		v := map[string]any{"method": u.Method(), "shares": sh.Shares, "threshold": sh.Threshold}
		if u.KMS != nil {
			v["egress_cidrs"] = u.KMS.EgressCIDRs
		}
		out = append(out, Decision{Key: "openbao_unseal", Value: v})
	}
	sortDecisions(out)
	return out
}

// idpDecision is the IdP decision: kind, name, domains, the OIDC issuer and
// client, and iam's egress to it when named (F-014 T-18d).
func idpDecision(d *installer.Decisions) map[string]any {
	v := map[string]any{"kind": d.IDP.Kind, "name": d.IDP.Name, "domains": d.IDP.Domains, "issuer": d.IDP.Issuer, "client_id": d.IDP.ClientID}
	if len(d.IDP.EgressCIDRs) > 0 {
		ports := d.IDP.EgressPorts
		if len(ports) == 0 {
			ports = []int{443}
		}
		v["egress"] = map[string]any{"cidrs": d.IDP.EgressCIDRs, "ports": ports}
	}
	return v
}

func sortDecisions(ds []Decision) {
	sort.Slice(ds, func(i, j int) bool { return ds[i].Key < ds[j].Key })
}

func replicas(m map[string]int) map[string]int {
	if m == nil {
		return map[string]int{}
	}
	return m
}

func recordDecisions(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, d := range Decisions(r.Decisions) {
			v, err := json.Marshal(d.Value)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "SELECT install.record_decision($1, $2, $3, $4, $5)", d.Key, v, d.Attested, nullable(d.Reason),
				r.operator()); err != nil {
				return fmt.Errorf("decision %s: %w", d.Key, err)
			}
		}
		return nil
	})
}

// recordPreflightRuns records every preflight run of the install and the
// overrides of the last one as deployment exceptions (design §3.8), in one
// transaction; the same again records nothing new.
func recordPreflightRuns(ctx context.Context, conn *pgx.Conn, _ audit.Emitter, r *Run) error {
	if len(r.Facts.Preflight) == 0 {
		return errors.New("no preflight run is recorded (step preflight)")
	}
	var exc []Exception
	err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, p := range r.Facts.Preflight {
			if _, err := tx.Exec(ctx, "SELECT install.record_preflight($1, $2, $3, $4, $5, $6, $7, $8)", p.RunID, p.Release, p.Purpose,
				p.Started, p.Finished, p.Result, p.Report, p.Digest); err != nil {
				return fmt.Errorf("preflight run %s: %w", p.RunID, err)
			}
		}
		last := r.Facts.Preflight[len(r.Facts.Preflight)-1]
		if last.Result != preflight.PassedWithOverrides {
			return nil
		}
		var rep preflight.Report
		if err := json.Unmarshal(last.Report, &rep); err != nil {
			return err
		}
		des, err := rep.DeploymentExceptions()
		if err != nil {
			return err
		}
		ids, err := preflight.RecordDeploymentExceptions(ctx, tx, &last, r.operator(), &rep)
		if err != nil {
			return err
		}
		for i, d := range des {
			exc = append(exc, Exception{Check: d.Check, Subject: d.Subject, Reason: d.Reason, ID: ids[i]})
		}
		return nil
	})
	if err != nil || exc == nil {
		return err
	}
	return r.AddFact(FactExceptions, exc)
}

func nullable(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}

// Events is step 9: the install log's events, replayed into the trail
// through install.submit_events (each keeps its id and time: a replay
// records nothing twice).
type Events struct{}

// Run implements Step.
func (Events) Run(ctx context.Context, r *Run) error {
	if r.DB == nil {
		return fmt.Errorf("the database connection (provisioning): %w", ErrNotAvailable)
	}
	conn, err := r.DB.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return replay(ctx, conn, r)
}

// replay submits every event of the log.
func replay(ctx context.Context, conn *pgx.Conn, r *Run) error {
	entries, err := ReadLog(r.log().Path())
	if err != nil {
		return err
	}
	_, err = installer.Replay(ctx, submitter{conn}, installer.EventsOf(entries))
	return err
}

type submitter struct{ conn *pgx.Conn }

func (s submitter) SubmitEvents(ctx context.Context, events []audit.Event) (int, error) {
	b, err := json.Marshal(events)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.conn.QueryRow(ctx, "SELECT install.submit_events($1::jsonb)", string(b)).Scan(&n)
	return n, err
}
