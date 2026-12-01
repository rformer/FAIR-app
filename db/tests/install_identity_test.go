package tests

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/authn"
	"github.com/rformer/fair-app/internal/authn/saml/samltest"
)

// F-014 T-18a (D-OQ8; the F-001 addition, design §10 item 8; migration
// 0172): the first identity provider and Platform Admin at install, as
// fairctl and `iam bootstrap idp|admin` record them (app_migrator acting
// as fair_owner). Only while nobody has signed in; the admin is created
// bound to the IdP's subject, never linked to an account by email; the
// same again is accepted (a resumed install), anything else refused;
// audited once each with the operator as actor.
func TestBootstrapIdPAdmin(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := installer(t, e)
	owner := func(f func(tx pgx.Tx) error) string {
		t.Helper()
		return pgState(pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
				return err
			}
			return f(tx)
		}))
	}
	key, err := samltest.NewKey("idp.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	b := authn.BootstrapIDP{Kind: "saml", Name: "Corp SSO", Domains: []string{"corp.example"}, Metadata: samlMetadata("https://idp.corp.example/entity", key),
		Operator: "Ops Olga"}
	var idp string
	bootIDP := func(b authn.BootstrapIDP) string {
		t.Helper()
		return owner(func(tx pgx.Tx) error {
			var err error
			idp, err = authn.BootstrapIdentityProvider(ctx, tx, b)
			return err
		})
	}
	var admin string
	bootAdmin := func(subject, email string) string {
		t.Helper()
		return owner(func(tx pgx.Tx) error {
			var err error
			admin, err = authn.BootstrapAdmin(ctx, tx, "Corp SSO", subject, email, "", "Ops Olga")
			return err
		})
	}

	// Only the installer's role.
	for _, role := range []string{"app_rw", "app_posture", "app_gateway", "app_migrator"} {
		for _, sql := range []string{"PERFORM iam.bootstrap_idp('saml', 'x', '{x.example}', '{\"a\":1}', '{}', 'eve')",
			"PERFORM iam.bootstrap_admin('x', 's', 'a@x.example', '', 'eve')", "PERFORM iam.nobody_signed_in()"} {
			if got := e.adminState("SET ROLE " + role + "; " + sql); got != "42501" {
				t.Errorf("%s: %s: %s", role, sql, got)
			}
		}
	}

	// Not once someone has signed in.
	e.mustOwner("INSERT INTO iam.app_user (email, display_name, last_login_at) VALUES ('taken@corp.example', 'Taken', now())")
	if got := bootIDP(b); got != "PF003/in_use" {
		t.Fatalf("in use: %s", got)
	}
	e.mustOwner("UPDATE iam.app_user SET last_login_at = NULL WHERE email = 'taken@corp.example'")

	// The IdP: once, enabled, the same again accepted, anything else refused.
	if got := bootIDP(b); got != "ok" {
		t.Fatalf("bootstrap idp: %s", got)
	}
	first := idp
	if got := bootIDP(b); got != "ok" || idp != first {
		t.Fatalf("the same again: %s %s", got, idp)
	}
	other, _ := samltest.NewKey("other.corp.example")
	changed := b
	changed.Metadata = samlMetadata("https://idp.corp.example/entity", other)
	if got := bootIDP(changed); got != "PF003/idp_differs" {
		t.Errorf("another certificate: %s", got)
	}
	second := b
	second.Name = "Second SSO"
	second.Domains = []string{"second.example"}
	if got := bootIDP(second); got != "PF003/idp_exists" {
		t.Errorf("a second IdP: %s", got)
	}
	bad := b
	bad.Metadata = []byte("<not-metadata/>")
	if got := bootIDP(bad); got == "ok" {
		t.Error("bad metadata accepted")
	}
	if got := e.adminQuery("SELECT kind || ':' || enabled || ':' || array_to_string(email_domains, ',') || ':' || metadata_source || ':' || (metadata ? 'entity_id') FROM iam.idp"); got != "saml:true:corp.example:file:true" {
		t.Errorf("idp: %s", got)
	}

	// The admin: never linked by email; the domain is the IdP's.
	if got := bootAdmin("00u-taken", "taken@corp.example"); got != "PF003/email_taken" {
		t.Errorf("an email of another account: %s", got)
	}
	if got := bootAdmin("00u-elsewhere", "jane@elsewhere.example"); got != "PF004/domain" {
		t.Errorf("another domain: %s", got)
	}
	if got := bootAdmin("00u1a2b3c4", "Jane.Admin@corp.example"); got != "ok" {
		t.Fatalf("bootstrap admin: %s", got)
	}
	jane := admin
	if got := e.adminQuery("SELECT u.email || ':' || u.external_id || ':' || u.source || ':' || u.status || ':' || iam.is_root_grantor(u.id) || ':' || (u.idp_id = '" + first + "') FROM iam.app_user u WHERE u.id = '" + jane + "'"); got != "jane.admin@corp.example:00u1a2b3c4:jit:active:true:true" {
		t.Errorf("admin: %s", got)
	}
	if got := e.adminQuery("SELECT user_id FROM iam.login_user('" + first + "', '00u1a2b3c4')"); got != jane {
		t.Errorf("the IdP's subject signs in as %s, want %s", got, jane)
	}
	if got := bootAdmin("00u1a2b3c4", "jane.admin@corp.example"); got != "ok" || admin != jane {
		t.Errorf("the same again: %s %s", got, admin)
	}
	if got := bootAdmin("00u1a2b3c4", "other@corp.example"); got != "PF003/admin_differs" {
		t.Errorf("the subject with another email: %s", got)
	}
	if got := bootAdmin("00u-second", "second@corp.example"); got != "PF003/admin_exists" {
		t.Errorf("a second admin: %s", got)
	}
	// Once someone has signed in, the same again is still accepted (a
	// resume), anything new refused.
	e.mustOwner("UPDATE iam.app_user SET last_login_at = now() WHERE id = '" + jane + "'")
	if got := bootAdmin("00u1a2b3c4", "jane.admin@corp.example"); got != "ok" {
		t.Errorf("resume after a sign-in: %s", got)
	}
	if got := bootIDP(b); got != "ok" {
		t.Errorf("resume the IdP after a sign-in: %s", got)
	}
	if got := bootAdmin("00u-late", "late@corp.example"); got != "PF003/in_use" {
		t.Errorf("a new admin after a sign-in: %s", got)
	}

	// Audited once each, the operator as actor.
	for typ, target := range map[string]string{"idp.bootstrapped": "idp:" + first, "user.admin_bootstrapped": "user:" + jane} {
		if got := e.adminQuery("SELECT count(*) || ':' || min(body ->> 'actor') FROM audit.intake WHERE body ->> 'type' = '" + typ +
			"' AND body ->> 'target' = '" + target + "'"); got != "1:operator:Ops Olga" {
			t.Errorf("%s: %s", typ, got)
		}
	}
}
