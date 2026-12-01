package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/authn"
	"github.com/rformer/fair-app/internal/migrate"
)

const bootstrapUsage = `usage:
  iam bootstrap idp -operator NAME -kind saml|oidc|keycloak -name NAME -domain DOMAIN [-domain DOMAIN]
      [-metadata FILE] [-issuer URL] [-client-id ID] [-client-secret-file PATH]
  iam bootstrap admin -operator NAME -idp NAME -subject SUBJECT -email EMAIL [-display NAME]`

// runBootstrap implements `iam bootstrap idp|admin` (F-001 addition; F-014
// T-18a, D-OQ8): the first identity provider and Platform Admin, at
// install, while nobody has signed in. fairctl install records both the
// same way (internal/authn.BootstrapIdentityProvider, BootstrapAdmin).
//
//	idp: saml takes -metadata (the IdP's metadata XML); oidc takes -issuer,
//	     -client-id and -client-secret-file (the path the iam service reads
//	     the secret from), and -metadata (a discovery document) or fetches
//	     the issuer's; keycloak (the bundled Keycloak) takes -issuer
//	     (https://HOST/realms/fair), -client-id and -client-secret-file.
//	admin: the user the IdP's subject identifies, created bound to it, made
//	     Platform Admin at the root; an email belonging to another account
//	     is refused, never linked.
//
// Repeating a command with the same values changes nothing; other values
// are refused. It connects as app_migrator (FAIR_MIGRATOR_PASSWORD_FILE and
// the libpq variables), acting as fair_owner; audited with the operator as
// actor (operator:NAME).
func runBootstrap(args []string) int {
	if err := bootstrap(args, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "iam bootstrap:", err)
		return 1
	}
	return 0
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func bootstrap(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "idp" && args[0] != "admin") {
		return errors.New(bootstrapUsage)
	}
	fs := flag.NewFlagSet("bootstrap "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	operator := fs.String("operator", "", "who runs the bootstrap (recorded as operator:NAME)")
	var b authn.BootstrapIDP
	var domains listFlag
	var metadata, idp, subject, email, display string
	if args[0] == "idp" {
		fs.StringVar(&b.Kind, "kind", "", "saml, oidc or keycloak")
		fs.StringVar(&b.Name, "name", "", "the IdP's name")
		fs.Var(&domains, "domain", "an email domain it serves (repeatable)")
		fs.StringVar(&metadata, "metadata", "", "saml: metadata XML; oidc: discovery document (else fetched from -issuer)")
		fs.StringVar(&b.Issuer, "issuer", "", "oidc and keycloak: the issuer")
		fs.StringVar(&b.ClientID, "client-id", "", "oidc and keycloak: the platform's client id")
		fs.StringVar(&b.ClientSecretFile, "client-secret-file", "", "oidc and keycloak: the client secret's path as the iam service reads it")
	} else {
		fs.StringVar(&idp, "idp", "", "the IdP's name")
		fs.StringVar(&subject, "subject", "", "the admin's subject at the IdP")
		fs.StringVar(&email, "email", "", "the admin's email address")
		fs.StringVar(&display, "display", "", "the admin's display name (default: the email)")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w\n%s", err, bootstrapUsage)
	}
	if fs.NArg() > 0 || strings.TrimSpace(*operator) == "" {
		return errors.New(bootstrapUsage)
	}
	env := os.Getenv("FAIR_ENV")
	if env == "" {
		env = "production"
	}
	if (os.Getenv("FAIR_REQUIRE_FIPS") != "false" || env == "production") && !fips140.Enabled() {
		return errors.New("FIPS 140 mode is required but not enabled")
	}
	if metadata != "" {
		var err error
		if b.Metadata, err = os.ReadFile(metadata); err != nil { // #nosec G304 -- the operator's metadata file
			return err
		}
	}
	b.Domains, b.Operator, b.Dev = domains, *operator, env == "development"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg, err := migrate.ConnConfig(env, os.Getenv("FAIR_MIGRATOR_PASSWORD_FILE"))
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	var id string
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE fair_owner"); err != nil {
			return err
		}
		var err error
		if args[0] == "idp" {
			id, err = authn.BootstrapIdentityProvider(ctx, tx, b)
		} else {
			id, err = authn.BootstrapAdmin(ctx, tx, idp, subject, email, display, *operator)
		}
		return err
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s %s\n", map[string]string{"idp": "identity provider", "admin": "platform admin"}[args[0]], id)
	return err
}
