package authn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The identity bootstrap (F-001 addition; F-014 T-18a, D-OQ8; migration
// 0172): the first identity provider and Platform Admin of an installation,
// recorded by `fairctl install` (step 8) or `iam bootstrap idp|admin`, on a
// connection as app_migrator acting as fair_owner. The database allows both
// only while nobody has signed in, creates the admin bound to the IdP's
// subject (never linking an account by email), accepts the same call again
// (a resumed install) and refuses anything else. Both are audited
// (idp.bootstrapped, user.admin_bootstrapped) with the operator as actor.

// KeycloakRealm is the bundled Keycloak's realm (deploy/keycloak) and
// KeycloakClientID its client for the platform.
const (
	KeycloakRealm    = "fair"
	KeycloakClientID = "fair-platform"
)

// BootstrapIDP describes the first identity provider.
type BootstrapIDP struct {
	Kind    string   // saml, oidc or keycloak
	Name    string   // its name (iam.idp.name)
	Domains []string // email domains (home-realm discovery)
	// Metadata: saml, the IdP's metadata XML; oidc, its discovery document
	// (fetched from Issuer when empty, FetchMetadata); keycloak, unused.
	Metadata []byte
	// Issuer: oidc, the issuer the discovery document must name; keycloak,
	// the bundled Keycloak's realm URL (https://HOST/realms/fair).
	Issuer string
	// ClientID and ClientSecretFile (oidc and keycloak): the platform's
	// client, and the path of the file holding its secret as the iam
	// service sees it (never the secret).
	ClientID, ClientSecretFile string
	Operator                   string // the operator's stated name
	Dev                        bool   // http endpoints allowed (development)
}

// Querier runs a statement returning one row: a transaction as fair_owner.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// BootstrapMetadata is the IdP's iam.idp.metadata and its trust anchors,
// checked as the IdP API checks an IdP before enabling it.
func BootstrapMetadata(ctx context.Context, b BootstrapIDP) (json.RawMessage, []string, error) {
	var md Metadata
	var err error
	switch b.Kind {
	case "saml":
		if len(b.Metadata) == 0 {
			return nil, nil, errors.New("authn: a SAML IdP needs its metadata file")
		}
		md, err = ParseSAMLMetadata(b.Metadata, b.Dev)
	case "oidc":
		doc := b.Metadata
		issuer := strings.TrimSuffix(b.Issuer, "/")
		if len(doc) == 0 {
			if issuer == "" {
				return nil, nil, errors.New("authn: an OIDC IdP needs its issuer or discovery document")
			}
			if doc, err = FetchMetadata(ctx, issuer+"/.well-known/openid-configuration", b.Dev); err != nil {
				return nil, nil, err
			}
		}
		md, err = ParseOIDCDiscovery(doc, issuer, b.Dev)
	case "keycloak":
		iss := strings.TrimSuffix(b.Issuer, "/")
		if !endpointOK(iss, b.Dev) || !strings.HasSuffix(iss, "/realms/"+KeycloakRealm) {
			return nil, nil, badMetadata("the bundled Keycloak's issuer is https://HOST/realms/%s, not %q", KeycloakRealm, b.Issuer)
		}
		oc := iss + "/protocol/openid-connect"
		fps := []string{"issuer:" + iss, "jwks_uri:" + oc + "/certs"}
		md = Metadata{Fields: map[string]any{"issuer": iss, "authorization_endpoint": oc + "/auth", "token_endpoint": oc + "/token",
			"jwks_uri": oc + "/certs"}, Fingerprints: fps}
	default:
		return nil, nil, fmt.Errorf("authn: IdP kind %q is not saml, oidc or keycloak", b.Kind)
	}
	if err != nil {
		return nil, nil, err
	}
	fields := md.Fields
	if b.Kind != "saml" {
		if b.ClientID == "" || b.ClientSecretFile == "" {
			return nil, nil, errors.New("authn: an OIDC IdP needs its client id and client secret file")
		}
		fields["client_id"], fields["client_secret_file"] = b.ClientID, b.ClientSecretFile
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, nil, err
	}
	fps, err := TrustFingerprints(b.Kind, raw)
	if err != nil {
		return nil, nil, err
	}
	return raw, fps, nil
}

// BootstrapIdentityProvider records the first identity provider, enabled,
// and returns its id (iam.bootstrap_idp); the same again returns the same.
func BootstrapIdentityProvider(ctx context.Context, q Querier, b BootstrapIDP) (string, error) {
	md, fps, err := BootstrapMetadata(ctx, b)
	if err != nil {
		return "", err
	}
	var id string
	if err := q.QueryRow(ctx, "SELECT iam.bootstrap_idp($1, $2, $3, $4, $5, $6)::text", b.Kind, b.Name, b.Domains, md, fps, b.Operator).
		Scan(&id); err != nil {
		return "", fmt.Errorf("authn: bootstrap IdP %s: %w", b.Name, err)
	}
	return id, nil
}

// BootstrapAdmin records the first Platform Admin: the user the IdP's
// subject identifies, created bound to it (iam.bootstrap_admin); the same
// again returns the same user. It returns the user's id.
func BootstrapAdmin(ctx context.Context, q Querier, idp, subject, email, name, operator string) (string, error) {
	var id string
	if err := q.QueryRow(ctx, "SELECT iam.bootstrap_admin($1, $2, $3, $4, $5)::text", idp, subject, email, name, operator).Scan(&id); err != nil {
		return "", fmt.Errorf("authn: bootstrap admin: %w", err)
	}
	return id, nil
}
