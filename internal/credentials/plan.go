// Package credentials is fairctl's credentials step (F-014 T-17; design
// §3.6, D-OQ9; F-014-AC-10): every credential an installation needs is
// generated here, from the FIPS 140-3 module's random source, and
// delivered only to Kubernetes Secrets or OpenBao KV v2 entries, never to
// output, chart values, the Helm release, ConfigMaps, the install report
// or logs. Each installation generates its own; nothing is shipped.
//
// Plan lists what an installation's decisions need, as groups of entries
// generated together (a key set whose halves must match, a password
// several Secrets hold); Deliver creates whatever is missing. It is
// resumable (design §3.4): an entry that exists is never generated again,
// and a group of several entries is first written whole to a staging
// entry in the same store, so an interrupted delivery completes with the
// same values. Where the entries go:
//
//   - the services' key directories (internal/keys, F-001 T-41) to the
//     mode's key store: Secrets fair-<service>-<dir> (kubernetes-secrets) or
//     OpenBao entries fair/<service>/<dir> (openbao);
//   - the backup, backup-signing and key-escrow keys (§3.11, D-OQ9) to the
//     mode's key store as well;
//   - the platform credentials the reference manifests mount (role
//     passwords, TLS, store credentials, NATS credentials, the export
//     signing key, CA certificates): Secrets in fair-platform, or with the
//     OpenBao key store KV entries fair/platform/<name> its agents render
//     into the same files (Agents; design §3.6, decided 2026-11-28);
//   - the bundled dependencies' credentials and server keys as Secrets in
//     their own namespaces (design §3.6: they run before, or are, the key
//     store).
package credentials

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/dbbootstrap"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/keys"
)

// Namespaces of the platform and its bundled dependencies (deploy/k8s,
// deploy/bundled).
const (
	NSPlatform = "fair-platform"
	NSData     = "fair-data"
	NSObjects  = "fair-objects"
	NSIdentity = "fair-identity"
	NSOpenBao  = "openbao"
)

// Secret types.
const (
	typeOpaque = "Opaque"
	typeTLS    = "kubernetes.io/tls"
	typeBasic  = "kubernetes.io/basic-auth"
)

// Entry is one generated entry: where it goes and what it holds.
type Entry struct {
	Location
	Type string // a Secret's type (Opaque when empty)
	Data map[string][]byte
}

// Group is entries generated together.
type Group struct {
	Name      string     // unique: [a-z0-9-]
	What      string     // what it is, for the summary
	Algorithm string     // how it is made
	Entries   []Location // where its entries go, in order
	// Generated is false for brought credentials, which are copied from the
	// files the decisions name.
	Generated bool

	gen    func(g *generator) ([]Entry, error)
	public func(entries []Entry) (map[string]string, error) // non-secret facts for the summary
	after  func(g *generator, entries []Entry) error
}

// generator is what groups are generated with.
type generator struct {
	now time.Time
	ca  *CA
	d   *installer.Decisions
	// idpSecret is the first IdP's client secret as delivered into iam's
	// secrets directory (the bundled Keycloak's client takes the same).
	idpSecret []byte
}

// internalCA is the CA the bundled dependencies' server certificates chain
// to, as the clients' CA file (FAIR_NATS_CA_FILE, FAIR_*_STORE_CA_FILE;
// F-014 T-18d): the installation CA, or the customer's issuer's CA file.
func (g *generator) internalCA() ([]byte, error) {
	if g.ca != nil {
		return g.ca.PEM, nil
	}
	if g.d.TLS.CAFile != "" {
		return readFile(g.d, g.d.TLS.CAFile)
	}
	return nil, errors.New("credentials: no internal CA for the bundled dependencies' clients")
}

// IDPClientSecret is the file of iam's secrets directory holding the
// first OIDC IdP's client secret (installrun.IDPClientSecretPath): copied
// from the decisions' idp.client_secret_file, or generated for the bundled
// Keycloak, whose client Secret holds the same value (F-014 T-18b).
const IDPClientSecret = "idp-client-secret" // #nosec G101 -- a file name, not a credential

// RolePasswordSecrets are the Secrets holding each role's password (key
// "password"), as the reference manifests mount them; the first is where
// the database step reads it. app_engine's is mounted by nothing (the
// engine has no database access) but kept so the role is re-asserted with
// the same password at every upgrade.
var RolePasswordSecrets = map[string][]string{
	"app_migrator":  {"iam-db-migrator"},
	"app_rw":        {"iam-db-app", "risk-db-app"},
	"app_engine":    {"engine-db-app"},
	"app_posture":   {"posture-db-app"},
	"app_gateway":   {"gateway-db-app"},
	"app_audit":     {"audit-db-app"},
	"app_notify":    {"notify-db-app"},
	"app_integrate": {"integrate-db-app"},
}

func secretAt(ns, name string) Location {
	return Location{Store: StoreSecret, Namespace: ns, Name: name}
}

func data(kv ...any) map[string][]byte {
	m := map[string][]byte{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1].([]byte)
	}
	return m
}

// svc are a Service's in-cluster names.
func svc(name, ns string) []string {
	return []string{name + "." + ns + ".svc", name + "." + ns, name + "." + ns + ".svc.cluster.local"}
}

// local are the names fairctl reaches a bundled dependency by through a
// port-forward.
var local = []string{"localhost"}

// Plan returns the credentials an installation's decisions need, in the
// order they are delivered (the installation CA before what it issues).
func Plan(d *installer.Decisions) ([]Group, error) {
	if d == nil {
		return nil, errors.New("credentials: no decisions")
	}
	if d.Mode == "saas" {
		return nil, errors.New("credentials: SaaS instances get their credentials at onboarding (F-012), not from fairctl")
	}
	openbao := d.KeyStore.Kind == "openbao"
	store := func(service, dir string) Location {
		if openbao {
			return Location{Store: StoreOpenBao, Path: "fair/" + service + "/" + dir}
		}
		return secretAt(NSPlatform, "fair-"+service+"-"+dir)
	}
	// platform is where a credential the reference manifests mount in
	// fair-platform goes: with OpenBao, the platform credentials its agents
	// render (Agents) are KV entries (design §3.6, decided 2026-11-28);
	// otherwise, and for the bundled dependencies below the key store, a
	// Secret.
	rendered := PlatformSecrets()
	platform := func(ns, name string) Location {
		if openbao && ns == NSPlatform && slices.Contains(rendered, name) {
			return Location{Store: StoreOpenBao, Path: PlatformPath(name)}
		}
		return secretAt(ns, name)
	}
	var gs []Group
	add := func(g Group) { gs = append(gs, g) }

	// 1. The services' keys: keys.Init's set, in memory.
	var keyLocs []Location
	for _, m := range keys.Mounts {
		keyLocs = append(keyLocs, store(m.Service, m.Dir))
	}
	add(Group{Name: "service-keys", What: "the services' keys (F-001 T-41 layout: JWT, login-ticket and checkpoint signing keys, peppers, DB and report context keys, AES-256 secrets keys, engine channel certificates)",
		Algorithm: "ECDSA P-256 keys and certificates; 32-byte secrets", Entries: keyLocs, Generated: true,
		gen: func(g *generator) ([]Entry, error) {
			files, _, err := keys.Generate(g.now)
			if err != nil {
				return nil, err
			}
			out := make([]Entry, len(keys.Mounts))
			for i, m := range keys.Mounts {
				out[i] = Entry{Location: keyLocs[i], Type: typeOpaque, Data: map[string][]byte{}}
				prefix := m.Service + "/" + m.Dir + "/"
				for p, b := range files {
					if strings.HasPrefix(p, prefix) && !strings.Contains(p[len(prefix):], "/") {
						out[i].Data[p[len(prefix):]] = b
					}
				}
				if len(out[i].Data) == 0 {
					return nil, fmt.Errorf("credentials: keys.Generate wrote nothing for %s", prefix)
				}
				if m.Service == keys.IAM && m.Dir == keys.SecretsDir {
					switch {
					case g.d.IDP.Kind == "oidc" && g.d.IDP.ClientSecretFile != "":
						s, err := readFile(g.d, g.d.IDP.ClientSecretFile)
						if err != nil {
							return nil, err
						}
						out[i].Data[IDPClientSecret] = bytes.TrimSpace(s)
					case g.d.IDP.Kind == "keycloak":
						out[i].Data[IDPClientSecret] = password()
					}
				}
			}
			return out, nil
		},
		after: func(g *generator, es []Entry) error {
			for i, m := range keys.Mounts {
				if m.Service == keys.IAM && m.Dir == keys.SecretsDir && i < len(es) {
					g.idpSecret = es[i].Data[IDPClientSecret]
				}
			}
			return nil
		}})

	// 2. The role passwords.
	for _, r := range dbbootstrap.LoginRoles {
		var locs []Location
		for _, name := range RolePasswordSecrets[r.Role] {
			locs = append(locs, platform(NSPlatform, name))
		}
		add(Group{Name: "role-" + strings.ReplaceAll(r.Role, "_", "-"), What: "the " + r.Role + " database role's password",
			Algorithm: "32 random bytes, base64url; sent to PostgreSQL only as a SCRAM-SHA-256 verifier", Entries: locs, Generated: true,
			gen: func(*generator) ([]Entry, error) {
				pw := password()
				out := make([]Entry, len(locs))
				for i, l := range locs {
					out[i] = Entry{Location: l, Type: typeOpaque, Data: data("password", pw)}
				}
				return out, nil
			}})
	}

	// 3. The posture export signing key (posture export-key).
	exportLoc := platform(NSPlatform, "posture-export-key")
	add(Group{Name: "posture-export-key", What: "the posture service's OSCAL export signing key (FAIR_EXPORT_SIGNING_KEY_FILE)",
		Algorithm: "ECDSA P-256", Entries: []Location{exportLoc}, Generated: true,
		gen: func(*generator) ([]Entry, error) {
			k, err := newKey()
			if err != nil {
				return nil, err
			}
			p, err := privatePEM(k)
			if err != nil {
				return nil, err
			}
			return []Entry{{Location: exportLoc, Type: typeOpaque, Data: data("export-signing.pem", p)}}, nil
		},
		public: publicOf("export-signing.pem", "export_key_id", "export_public_key")})

	// 4. Backups (§3.11, D-OQ9): the data key-wrapping key, the manifest
	// signing key and the key-escrow key, in the mode's store.
	backup := func(dir string) Location {
		if openbao {
			return Location{Store: StoreOpenBao, Path: "fair/backup/" + dir}
		}
		return secretAt(NSPlatform, "fair-backup-"+dir)
	}
	bk, bs, be := backup("key"), backup("signing"), backup("key-escrow")
	// The bundled PostgreSQL's backup sidecar (cmd/pgbackup, F-014 T-24)
	// runs below the key store (design §3.6): its copies of the backup key
	// and the signing key are Secrets in fair-data, mounted only into it.
	bkLocs, bsLocs := []Location{bk}, []Location{bs}
	if d.Dependencies.Postgres.Bundled {
		bkLocs = append(bkLocs, secretAt(NSData, "pgbackup-key"))
		bsLocs = append(bsLocs, secretAt(NSData, "pgbackup-signing"))
	}
	add(Group{Name: "backup-key", What: "the backup key (wraps each backup set's data keys)", Algorithm: "AES-256 key (32 random bytes)",
		Entries: bkLocs, Generated: true,
		gen: func(*generator) ([]Entry, error) {
			k := secretFile()
			out := make([]Entry, len(bkLocs))
			for i, l := range bkLocs {
				out[i] = Entry{Location: l, Type: typeOpaque, Data: data("backup.key", k)}
			}
			return out, nil
		}})
	add(Group{Name: "backup-signing", What: "the backup manifest signing key", Algorithm: "ECDSA P-256", Entries: bsLocs, Generated: true,
		gen: func(*generator) ([]Entry, error) {
			k, err := newKey()
			if err != nil {
				return nil, err
			}
			p, err := privatePEM(k)
			if err != nil {
				return nil, err
			}
			out := make([]Entry, len(bsLocs))
			for i, l := range bsLocs {
				out[i] = Entry{Location: l, Type: typeOpaque, Data: data("backup-signing.pem", p)}
			}
			return out, nil
		},
		public: publicOf("backup-signing.pem", "backup_signing_key_id", "backup_signing_public_key")})
	add(Group{Name: "key-escrow", What: "the key-escrow key (encrypts the key store's snapshots)", Algorithm: "AES-256 key (32 random bytes)",
		Entries: []Location{be}, Generated: true,
		gen: func(*generator) ([]Entry, error) {
			return []Entry{{Location: be, Type: typeOpaque, Data: data("key-escrow.key", secretFile())}}, nil
		}})

	dep := d.Dependencies
	// 5. Internal TLS from the installation CA.
	if d.TLS.Issuer == "" || d.TLS.Issuer == "installation-ca" {
		caLoc := secretAt(NSPlatform, "fair-installation-ca")
		add(Group{Name: "installation-ca", What: "the installation CA (internal TLS); its key is mounted by no workload", Algorithm: "ECDSA P-256, self-signed, path length 0, 10 years",
			Entries: []Location{caLoc}, Generated: true,
			gen: func(g *generator) ([]Entry, error) {
				ca, err := NewCA(g.now)
				if err != nil {
					return nil, err
				}
				kp, err := privatePEM(ca.Key)
				if err != nil {
					return nil, err
				}
				return []Entry{{Location: caLoc, Type: typeOpaque, Data: data("ca.crt", ca.PEM, "ca.key", kp)}}, nil
			},
			after: func(g *generator, es []Entry) error {
				ca, err := LoadCA(es[0].Data["ca.crt"], es[0].Data["ca.key"])
				if err != nil {
					return err
				}
				g.ca = ca
				return nil
			},
			public: func(es []Entry) (map[string]string, error) {
				ca, err := LoadCA(es[0].Data["ca.crt"], es[0].Data["ca.key"])
				if err != nil {
					return nil, err
				}
				return map[string]string{"ca_sha256": ca.Fingerprint(), "ca_not_after": ca.Cert.NotAfter.UTC().Format(time.RFC3339)}, nil
			}})
		leaf := func(ns, name string, spec LeafSpec) {
			loc := platform(ns, name)
			add(Group{Name: "tls-" + ns + "-" + name, What: "TLS for " + strings.Join(append(slices.Clone(spec.DNSNames), spec.URIs...), ", "),
				Algorithm: "ECDSA P-256, issued by the installation CA, 397 days", Entries: []Location{loc}, Generated: true,
				gen: func(g *generator) ([]Entry, error) {
					if g.ca == nil {
						return nil, errors.New("credentials: no installation CA")
					}
					c, k, err := g.ca.Issue(spec, g.now)
					if err != nil {
						return nil, err
					}
					return []Entry{{Location: loc, Type: typeTLS, Data: data("tls.crt", c, "tls.key", k, "ca.crt", g.ca.PEM)}}, nil
				}})
		}
		caOnly := func(ns, name, what string) {
			loc := platform(ns, name)
			add(Group{Name: "ca-" + ns + "-" + name, What: "the installation CA's certificate for " + what, Algorithm: "certificate only (no key)",
				Entries: []Location{loc}, Generated: true,
				gen: func(g *generator) ([]Entry, error) {
					if g.ca == nil {
						return nil, errors.New("credentials: no installation CA")
					}
					return []Entry{{Location: loc, Type: typeOpaque, Data: data("ca.crt", g.ca.PEM)}}, nil
				}})
		}
		for _, s := range []string{"iam", "audit", "risk", "notify", "integrate", "posture", "gateway"} {
			leaf(NSPlatform, s+"-tls", LeafSpec{CommonName: s + "." + NSPlatform + ".svc", DNSNames: svc(s, NSPlatform), Server: true})
		}
		caOnly(NSPlatform, "gateway-ca", "the integrate service's connections to the gateway")
		if d.Scanner.Access == "grant" {
			leaf(NSPlatform, "posture-scanner-tls", LeafSpec{CommonName: "posture-scanner", URIs: []string{"spiffe://fair-platform/posture-scanner"}, Client: true})
		}
		if dep.Postgres.Bundled {
			var names []string
			for _, s := range []string{"fair-db-rw", "fair-db-ro", "fair-db-r"} {
				names = append(names, svc(s, NSData)...)
				names = append(names, s)
			}
			leaf(NSData, "fair-db-server-tls", LeafSpec{CommonName: "fair-db-rw." + NSData + ".svc", DNSNames: append(names, local...), IPs: []string{"127.0.0.1"}, Server: true})
			caOnly(NSData, "fair-db-server-ca", "the bundled PostgreSQL (CloudNativePG serverCASecret)")
			caOnly(NSPlatform, "db-ca", "the services' connections to the bundled PostgreSQL (PGSSLROOTCERT)")
			leaf(NSData, "cnpg-webhook-cert", LeafSpec{CommonName: "cnpg-webhook-service." + NSData + ".svc", DNSNames: svc("cnpg-webhook-service", NSData), Server: true})
			// The backup plugin's mutual TLS with the operator (F-014 T-24):
			// each side pins the other's certificate.
			leaf(NSData, "pgbackup-tls", LeafSpec{CommonName: "pgbackup", DNSNames: append([]string{"pgbackup"}, svc("pgbackup", NSData)...), Server: true})
			leaf(NSData, "pgbackup-client-tls", LeafSpec{CommonName: "cnpg-operator", URIs: []string{"spiffe://fair-data/cnpg-operator"}, Client: true})
		}
		if dep.NATS.Bundled {
			leaf(NSPlatform, "nats-tls", LeafSpec{CommonName: "nats." + NSPlatform + ".svc",
				DNSNames: append(append(svc("nats", NSPlatform), "*.nats-headless."+NSPlatform+".svc"), local...), IPs: []string{"127.0.0.1"}, Server: true, Client: true})
		}
		if dep.ObjectStore.Bundled {
			leaf(NSObjects, "versitygw-tls", LeafSpec{CommonName: "versitygw." + NSObjects + ".svc", DNSNames: append(svc("versitygw", NSObjects), local...), IPs: []string{"127.0.0.1"}, Server: true})
		}
		if dep.OpenBao.Bundled {
			leaf(NSOpenBao, "openbao-tls", LeafSpec{CommonName: "openbao." + NSOpenBao + ".svc",
				DNSNames: append(append(svc("openbao", NSOpenBao), "*.openbao-internal."+NSOpenBao+".svc"), local...), IPs: []string{"127.0.0.1"}, Server: true, Client: true})
		}
		if dep.Collector.Bundled {
			leaf(NSPlatform, "otelcol-tls", LeafSpec{CommonName: "otelcol." + NSPlatform + ".svc", DNSNames: svc("otelcol", NSPlatform), Server: true})
		}
		if dep.Keycloak.Bundled {
			// Keycloak in FIPS strict mode reads only a BCFKS key store
			// (Secret keycloak-tls); its source key pair and the key store's
			// password are generated here, and the BCFKS conversion runs in
			// the Keycloak image at install (T-18).
			loc := secretAt(NSIdentity, "keycloak-tls-source")
			spec := LeafSpec{CommonName: "keycloak." + NSIdentity + ".svc", DNSNames: append(svc("keycloak", NSIdentity), d.Hosts.Keycloak), Server: true}
			add(Group{Name: "tls-keycloak", What: "TLS for the bundled Keycloak and its BCFKS key store's password", Algorithm: "ECDSA P-256, issued by the installation CA, 397 days; 32-byte password",
				Entries: []Location{loc}, Generated: true,
				gen: func(g *generator) ([]Entry, error) {
					if g.ca == nil {
						return nil, errors.New("credentials: no installation CA")
					}
					c, k, err := g.ca.Issue(spec, g.now)
					if err != nil {
						return nil, err
					}
					return []Entry{{Location: loc, Type: typeOpaque, Data: data("tls.crt", c, "tls.key", k, "ca.crt", g.ca.PEM, "keystore-password", password())}}, nil
				}})
			caOnly(NSIdentity, "keycloak-db-ca", "Keycloak's connection to the bundled PostgreSQL")
		}
	}

	// 6. The bundled PostgreSQL's superuser (the database step's
	// administrative connection).
	if dep.Postgres.Bundled {
		loc := secretAt(NSData, "fair-db-superuser")
		add(Group{Name: "postgres-superuser", What: "the bundled PostgreSQL's superuser (fairctl's database bootstrap only)", Algorithm: "32 random bytes, base64url",
			Entries: []Location{loc}, Generated: true,
			gen: func(*generator) ([]Entry, error) {
				return []Entry{{Location: loc, Type: typeBasic, Data: data("username", []byte("postgres"), "password", password())}}, nil
			}})
	}

	// 7. Object storage: the bundled store's root and one account per
	// bucket, or the brought store's keys copied from the decisions' files.
	st := dep.ObjectStore
	type bucket struct{ secret, bucket string }
	buckets := []bucket{{"audit-store", st.AuditBucket}, {"report-store", st.ReportBucket}}
	if st.WORMBucket != "" {
		buckets = append(buckets, bucket{"audit-worm", st.WORMBucket})
	}
	// The backup bucket (F-014 T-24): fairctl backup and the fair-backup
	// CronJob read it from fair-platform, the bundled PostgreSQL's backup
	// sidecar from fair-data.
	buckets = append(buckets, bucket{"backup-store", st.BackupBucketName()})
	locsOf := func(b bucket) []Location {
		l := []Location{platform(NSPlatform, b.secret)}
		if b.secret == "backup-store" && dep.Postgres.Bundled {
			l = append(l, secretAt(NSData, b.secret))
		}
		return l
	}
	if st.Bundled {
		root := secretAt(NSObjects, "versitygw-root")
		add(Group{Name: "object-store-root", What: "the bundled object store's root account (given to no service)", Algorithm: "20-character access key id, 30 random bytes secret key",
			Entries: []Location{root}, Generated: true,
			gen: func(*generator) ([]Entry, error) {
				return []Entry{{Location: root, Type: typeOpaque, Data: data("access-key-id", accessKeyID(), "secret-access-key", secretAccessKey())}}, nil
			}})
		for _, b := range buckets {
			locs := locsOf(b)
			add(Group{Name: "object-store-" + b.secret, What: "the bundled object store's account for bucket " + b.bucket + " (owns only that bucket)",
				Algorithm: "20-character access key id, 30 random bytes secret key", Entries: locs, Generated: true,
				gen: func(g *generator) ([]Entry, error) {
					ca, err := g.internalCA()
					if err != nil {
						return nil, err
					}
					ak, sk := accessKeyID(), secretAccessKey()
					out := make([]Entry, len(locs))
					for i, l := range locs {
						out[i] = Entry{Location: l, Type: typeOpaque, Data: data("access-key", ak, "secret-key", sk, "ca.crt", ca)}
					}
					return out, nil
				},
				public: func([]Entry) (map[string]string, error) { return map[string]string{"bucket": b.bucket}, nil }})
		}
	} else {
		var locs []Location
		for _, b := range buckets {
			locs = append(locs, locsOf(b)...)
		}
		add(Group{Name: "object-store-brought", What: "the brought object store's credentials (copied from the decisions' files)", Algorithm: "copied",
			Entries: locs,
			gen: func(g *generator) ([]Entry, error) {
				ak, err := readFile(g.d, st.AccessKeyFile)
				if err != nil {
					return nil, err
				}
				sk, err := readFile(g.d, st.SecretKeyFile)
				if err != nil {
					return nil, err
				}
				out := make([]Entry, len(locs))
				for i, l := range locs {
					out[i] = Entry{Location: l, Type: typeOpaque, Data: data("access-key", ak, "secret-key", sk)}
				}
				// The store's CA, when not one the system roots verify
				// (FAIR_*_STORE_CA_FILE; F-014 T-18d).
				if st.CAFile != "" {
					ca, err := readFile(g.d, st.CAFile)
					if err != nil {
						return nil, err
					}
					for i := range out {
						out[i].Data["ca.crt"] = ca
					}
				}
				return out, nil
			}})
	}
	if !dep.Postgres.Bundled {
		loc := platform(NSPlatform, "db-ca")
		add(Group{Name: "db-ca-brought", What: "the brought PostgreSQL's CA certificate (PGSSLROOTCERT)", Algorithm: "copied", Entries: []Location{loc},
			gen: func(g *generator) ([]Entry, error) {
				b, err := readFile(g.d, dep.Postgres.CAFile)
				if err != nil {
					return nil, err
				}
				return []Entry{{Location: loc, Type: typeOpaque, Data: data("ca.crt", b)}}, nil
			}})
	}

	// 8. NATS: the bundled server's operator, accounts and users, or the
	// brought server's credentials copied for each client.
	var natsLocs []Location
	for _, u := range NATSUsers {
		natsLocs = append(natsLocs, platform(NSPlatform, u.Secret))
	}
	if dep.NATS.Bundled {
		auth, signing := secretAt(NSPlatform, "nats-auth"), secretAt(NSPlatform, "fair-nats-signing")
		locs := append([]Location{auth, signing}, natsLocs...)
		add(Group{Name: "nats", What: "the bundled NATS's operator, accounts and users (decentralized JWT authentication)",
			Algorithm: "Ed25519 NKEYs, signed NATS JWTs", Entries: locs, Generated: true,
			gen: func(g *generator) ([]Entry, error) {
				a, err := newNATSAuth(g.now)
				if err != nil {
					return nil, err
				}
				out := []Entry{
					{Location: auth, Type: typeOpaque, Data: data("resolver.conf", a.resolver)},
					{Location: signing, Type: typeOpaque, Data: a.signing},
				}
				ca, err := g.internalCA()
				if err != nil {
					return nil, err
				}
				for i, u := range NATSUsers {
					out = append(out, Entry{Location: natsLocs[i], Type: typeOpaque, Data: data(u.Name+".creds", a.creds[u.Name], "ca.crt", ca)})
				}
				return out, nil
			}})
	} else {
		add(Group{Name: "nats-brought", What: "the brought NATS's credentials (copied from the decisions' file)", Algorithm: "copied", Entries: natsLocs,
			gen: func(g *generator) ([]Entry, error) {
				c, err := readFile(g.d, dep.NATS.CredentialsFile)
				if err != nil {
					return nil, err
				}
				ca, err := readFile(g.d, dep.NATS.CAFile)
				if err != nil {
					return nil, err
				}
				out := make([]Entry, len(NATSUsers))
				for i, u := range NATSUsers {
					out[i] = Entry{Location: natsLocs[i], Type: typeOpaque, Data: data(u.Name+".creds", c, "ca.crt", ca)}
				}
				return out, nil
			}})
	}

	// 9. The bundled Keycloak's bootstrap administrator, client secret and
	// database password.
	if dep.Keycloak.Bundled {
		admin, client := secretAt(NSIdentity, "keycloak-admin"), secretAt(NSIdentity, "keycloak-client")
		add(Group{Name: "keycloak-admin", What: "the bundled Keycloak's temporary bootstrap administrator", Algorithm: "32 random bytes, base64url",
			Entries: []Location{admin}, Generated: true,
			gen: func(*generator) ([]Entry, error) {
				return []Entry{{Location: admin, Type: typeOpaque, Data: data("password", password())}}, nil
			}})
		add(Group{Name: "keycloak-client", What: "the bundled Keycloak's client secret for the platform", Algorithm: "32 random bytes, base64url",
			Entries: []Location{client}, Generated: true,
			gen: func(g *generator) ([]Entry, error) {
				if g.d.IDP.Kind != "keycloak" {
					return []Entry{{Location: client, Type: typeOpaque, Data: data("client-secret", password())}}, nil
				}
				if len(g.idpSecret) == 0 {
					return nil, errors.New("credentials: iam's copy of the Keycloak client secret is missing")
				}
				return []Entry{{Location: client, Type: typeOpaque, Data: data("client-secret", g.idpSecret)}}, nil
			}})
		dbData, dbIdentity := secretAt(NSData, "keycloak-db"), secretAt(NSIdentity, "keycloak-db")
		add(Group{Name: "keycloak-db", What: "the bundled Keycloak's database role's password", Algorithm: "32 random bytes, base64url",
			Entries: []Location{dbData, dbIdentity}, Generated: true,
			gen: func(*generator) ([]Entry, error) {
				pw := password()
				return []Entry{
					{Location: dbData, Type: typeBasic, Data: data("username", []byte("keycloak"), "password", pw)},
					{Location: dbIdentity, Type: typeBasic, Data: data("username", []byte("keycloak"), "password", pw)},
				}, nil
			}})
	}

	seen := map[string]bool{}
	for _, g := range gs {
		for _, l := range g.Entries {
			if err := l.check(); err != nil {
				return nil, err
			}
			if seen[l.String()] {
				return nil, fmt.Errorf("credentials: %s planned twice", l)
			}
			seen[l.String()] = true
		}
	}
	return gs, nil
}

// publicOf reports a private key entry's public half: its id and PEM.
func publicOf(file, idKey, pemKey string) func([]Entry) (map[string]string, error) {
	return func(es []Entry) (map[string]string, error) {
		k, err := parsePrivatePEM(es[0].Data[file])
		if err != nil {
			return nil, err
		}
		id, err := keyID(&k.PublicKey)
		if err != nil {
			return nil, err
		}
		p, err := publicPEM(&k.PublicKey)
		if err != nil {
			return nil, err
		}
		return map[string]string{idKey: id, pemKey: string(p)}, nil
	}
}

// readFile reads a brought credential's file (relative paths against the
// decisions file); its content is never printed.
func readFile(d *installer.Decisions, p string) ([]byte, error) {
	if p == "" {
		return nil, errors.New("credentials: the decisions name no file")
	}
	b, err := os.ReadFile(d.Path(p)) // #nosec G304 -- a file the operator's decisions name
	if err != nil {
		return nil, fmt.Errorf("credentials: %s: %w", path.Base(p), errors.Unwrap(err))
	}
	if len(b) == 0 || len(b) > 1<<20 {
		return nil, fmt.Errorf("credentials: %s is empty or larger than 1 MiB", path.Base(p))
	}
	return b, nil
}

// RolePasswords reads each login role's password from the store, for the
// database step (dbbootstrap.Run): from the first Secret of
// RolePasswordSecrets, or its OpenBao entry when s has a KV store.
func RolePasswords(ctx context.Context, s Stores) (map[string]string, error) {
	out := map[string]string{}
	for _, r := range dbbootstrap.LoginRoles {
		l := secretAt(NSPlatform, RolePasswordSecrets[r.Role][0])
		if s.KV != nil && slices.Contains(PlatformSecrets(), l.Name) {
			l = Location{Store: StoreOpenBao, Path: PlatformPath(l.Name)}
		}
		d, ok, err := s.get(ctx, l)
		if err != nil {
			return nil, fmt.Errorf("credentials: %s: %w", l, err)
		}
		if !ok || len(d["password"]) == 0 {
			return nil, fmt.Errorf("credentials: %s holds no password (run the credentials step first)", l)
		}
		out[r.Role] = string(d["password"])
	}
	return out, nil
}
