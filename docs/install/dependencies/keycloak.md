# Identity provider and the bundled Keycloak

People sign in through an identity provider (IdP) over SAML 2.0 or OpenID Connect. The platform has no passwords of its own, apart from break-glass accounts, which use security keys and are off by default.

## Brought identity provider

Name the IdP in the decisions file:

- **SAML:** `idp.kind: saml`, `metadata_file` (the IdP's metadata), `name`, `domains` (the email domains it signs in). SAML needs no egress from the platform to the IdP.
- **OpenID Connect:** `idp.kind: oidc`, `issuer`, `client_id`, `client_secret_file`, `name`, `domains`, and `egress_cidrs` (and `egress_ports`, default 443): the IdP's addresses, the iam service's only egress to it, for discovery, keys and tokens.

The first Platform Admin is `admin.email` with `admin.subject`, their subject at that IdP. The install creates that user bound to the subject; it never links an account by email. Further IdPs, SCIM provisioning and group mappings are set up in the application afterwards.

The IdP must assert multi-factor authentication for the platform's rules (MFA for every user, or for privileged users, by the posture profile). Privileged users need a phishing-resistant method.

## Bundled Keycloak

```yaml
idp:
  kind: keycloak
  name: FAIR Keycloak
  domains: [example.com]
dependencies:
  keycloak:
    bundled: true
  postgres:
    bundled: true
hosts:
  keycloak: login.fair.example.com
```

For an organization without an IdP of its own, the chart runs Keycloak in FIPS strict mode (BC-FIPS) in the namespace `fair-identity`, with the FAIR realm: smart card, or a password with a security key or TOTP. It needs the bundled PostgreSQL and its own public host (`hosts.keycloak`). See [the bundled Keycloak](../keycloak.md) for the realm, what it allows and what the platform enforces.

## When the IdP is down

If nobody can sign in, follow [IdP-outage recovery](../../operations/idp-outage-recovery.md). Decide at install whether to enable break-glass accounts ([break-glass](../breakglass.md)).
