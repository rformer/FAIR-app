package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/rformer/fair-app/internal/authn/saml/samltest"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/preflight"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
)

// F-014 T-33 (F-014-AC-05, AC-06, AC-42; design §3.17, D-OQ7): the
// install matrix's parameters for TestInstallKind and
// TestSTRIDEF014NoEgress (.github/workflows/install-matrix.yml, and the
// pull-request job install-matrix-pr in ci.yml). Each leg is one
// combination, from the environment:
//
//	FAIR_KIND_MINOR             the Kubernetes minor of the kind node image
//	                            (kindNodeImages: the three platforms.json
//	                            tests); empty for kindNodeImage
//	FAIR_INSTALL_DEPS           bundled (default) or brought: PostgreSQL 16
//	                            and an S3 store with Object Lock as containers
//	                            beside the cluster (TLS, verified), a SAML
//	                            IdP by metadata, keys in Kubernetes Secrets
//	FAIR_INSTALL_NETWORK        connected (default) or no-egress: mode
//	                            air-gapped, and every connection from the
//	                            cluster's nodes and pods to an address outside
//	                            the private ranges rejected (iptables, sudo)
//	                            once the images are in the cluster's registry
//	FAIR_INSTALL_CLUSTER        kind (default) or existing: a cluster made by
//	                            scripts/install-cluster.sh (RKE2, MicroShift),
//	                            with FAIR_INSTALL_KUBECONFIG,
//	                            FAIR_INSTALL_REGISTRY (host:port its nodes
//	                            pull from over HTTP), FAIR_INSTALL_API_SERVER_CIDR,
//	                            FAIR_INSTALL_STORAGE_CLASS,
//	                            FAIR_INSTALL_HOST_ADDRESS (this host's address
//	                            as the pods reach it: the brought
//	                            dependencies' ports are published there),
//	                            FAIR_INSTALL_POD_CIDR and
//	                            FAIR_INSTALL_INTERNAL_CIDRS (no-egress)
//	FAIR_INSTALL_DISTRIBUTION   the leg's distribution (platforms.json name)
//	FAIR_INSTALL_TIMINGS        a file for the leg's timings (JSON), which
//	                            the matrix's summary compares with the NFRs
//
// The timings are checked here: the preflight within 5 minutes and the
// install from the package within 60 minutes once the images are in the
// registry (requirements, Performance); a leg over either fails.

const (
	clusterKind     = "kind"
	clusterExisting = "existing"
	depsBundled     = "bundled"
	depsBrought     = "brought"
	networkConnect  = "connected"
	networkNoEgress = "no-egress"

	broughtPostgresImage = "postgres:16@sha256:3950ad7c3148ca2175ef1b6c36c9efbf78957ae8fbe8b3a5d7c35af50500382f"
	broughtS3Image       = "versity/versitygw:v1.9.0@sha256:eb7f786fcd91e72194e48fcf1ac16302d686bf8e3a71434bdbc067a6efd3fdc7"

	// The NFR targets (F-014 requirements, Performance).
	nfrPreflight = 5 * time.Minute
	nfrInstall   = 60 * time.Minute
)

// kindNodeImages are kind v0.33.0's node images (its release notes) for
// the Kubernetes minors deploy/platforms.json names as tested
// (TestKindNodeImagesCoverPlatforms keeps them equal).
var kindNodeImages = map[string]string{
	"1.34": "kindest/node:v1.34.11@sha256:44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d",
	"1.35": "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0",
	"1.36": "kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed",
}

// privateRanges are the destinations the no-egress block lets through:
// the private, loopback, link-local and shared ranges (the cluster, its
// registry and the brought dependencies live there).
var privateRanges = map[bool][]string{
	true:  {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16"},
	false: {"fc00::/7", "fe80::/10", "::1/128"},
}

type installParams struct {
	Leg           string
	Cluster       string
	Minor         string
	NodeImage     string
	Distribution  string
	Deps          string
	Network       string
	Kubeconfig    string
	Registry      string
	APIServerCIDR string
	StorageClass  string
	HostAddress   string
	PodCIDR       string
	InternalCIDRs []string
	Timings       string
	// Prefix names the kind cluster (default "fair-install-"); KeyStore
	// "kubernetes-secrets" keeps a bundled leg's keys in Kubernetes Secrets
	// in place of the bundled OpenBao (F-014 T-24's TestBackupRestore).
	Prefix   string
	KeyStore string
}

// bundledOpenBao reports whether the leg's key store is the bundled OpenBao.
func (p installParams) bundledOpenBao() bool {
	return p.Deps == depsBundled && p.KeyStore != "kubernetes-secrets"
}

// paramsFromEnv reads a leg's parameters; anything unknown fails the test.
func paramsFromEnv(t *testing.T) installParams {
	t.Helper()
	env := func(name, def string) string {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
		return def
	}
	p := installParams{
		Cluster: env("FAIR_INSTALL_CLUSTER", clusterKind), Minor: env("FAIR_KIND_MINOR", ""), Distribution: env("FAIR_INSTALL_DISTRIBUTION", "kubernetes"),
		Deps: env("FAIR_INSTALL_DEPS", depsBundled), Network: env("FAIR_INSTALL_NETWORK", networkConnect), Timings: env("FAIR_INSTALL_TIMINGS", ""),
		StorageClass: env("FAIR_INSTALL_STORAGE_CLASS", "standard"),
	}
	if !slices.Contains([]string{depsBundled, depsBrought}, p.Deps) {
		t.Fatalf("FAIR_INSTALL_DEPS %q: bundled or brought", p.Deps)
	}
	if !slices.Contains([]string{networkConnect, networkNoEgress}, p.Network) {
		t.Fatalf("FAIR_INSTALL_NETWORK %q: connected or no-egress", p.Network)
	}
	switch p.Cluster {
	case clusterKind:
		p.NodeImage = kindNodeImage
		if p.Minor != "" {
			img, ok := kindNodeImages[p.Minor]
			if !ok {
				t.Fatalf("FAIR_KIND_MINOR %q: one of %v", p.Minor, sortedMinors())
			}
			p.NodeImage = img
		}
	case clusterExisting:
		p.Kubeconfig, p.Registry = env("FAIR_INSTALL_KUBECONFIG", ""), env("FAIR_INSTALL_REGISTRY", "")
		p.APIServerCIDR, p.HostAddress = env("FAIR_INSTALL_API_SERVER_CIDR", ""), env("FAIR_INSTALL_HOST_ADDRESS", "")
		p.PodCIDR = env("FAIR_INSTALL_POD_CIDR", "")
		if v := env("FAIR_INSTALL_INTERNAL_CIDRS", ""); v != "" {
			p.InternalCIDRs = strings.Split(v, ",")
		}
		if p.Kubeconfig == "" || p.Registry == "" || p.APIServerCIDR == "" || os.Getenv("FAIR_INSTALL_STORAGE_CLASS") == "" {
			t.Fatal("an existing cluster needs FAIR_INSTALL_KUBECONFIG, FAIR_INSTALL_REGISTRY, FAIR_INSTALL_API_SERVER_CIDR and FAIR_INSTALL_STORAGE_CLASS")
		}
		// Never the user's own clusters: the matrix's kubeconfig only.
		if home, err := os.UserHomeDir(); err == nil {
			if abs, err := filepath.Abs(p.Kubeconfig); err == nil && strings.HasPrefix(abs, filepath.Join(home, ".kube")) {
				t.Fatalf("FAIR_INSTALL_KUBECONFIG %s: not a kubeconfig under ~/.kube", p.Kubeconfig)
			}
		}
		if p.Deps == depsBrought && p.HostAddress == "" {
			t.Fatal("brought dependencies beside an existing cluster need FAIR_INSTALL_HOST_ADDRESS")
		}
		if p.Network == networkNoEgress && (p.PodCIDR == "" || len(p.InternalCIDRs) == 0) {
			t.Fatal("no-egress on an existing cluster needs FAIR_INSTALL_POD_CIDR and FAIR_INSTALL_INTERNAL_CIDRS")
		}
	default:
		t.Fatalf("FAIR_INSTALL_CLUSTER %q: kind or existing", p.Cluster)
	}
	minor := p.Minor
	if minor == "" {
		minor = "default"
	}
	p.Leg = fmt.Sprintf("%s %s %s %s", p.Distribution, minor, p.Deps, p.Network)
	return p
}

// sortedMinors are kindNodeImages' minors, oldest first.
func sortedMinors() []string {
	out := make([]string, 0, len(kindNodeImages))
	for k := range kindNodeImages {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b string) int { return minorOf(a) - minorOf(b) })
	return out
}

// installResult is what a leg's own checks read after the install.
type installResult struct {
	Preflight *preflight.Report
	Kube      *provisionpkg.Kube
	Release   []map[string]any
	Decisions *installer.Decisions
	// The leg's environment for tests that go on (TestBackupRestore): the
	// cluster, the start, the temporary directory, the decisions file, the
	// verified package and fairctl's environment.
	Env     *kindEnv
	Start   time.Time
	Tmp     string
	DecFile string
	Package string
	Vars    map[string]string
	// Digests are the images pushed to the test registry and KeyFile the
	// pinned release key (TestUpgradeInstaller re-packages them, F-014 T-28).
	Digests map[string]string
	KeyFile string
}

// installTiming are a leg's durations.
type installTiming struct {
	Preflight time.Duration
	Install   time.Duration
}

// mode is the leg's deployment mode: no egress is the air-gapped mode.
func (k *kindEnv) mode() string {
	if k.p.Network == networkNoEgress {
		return license.ModeAirGapped
	}
	return license.ModeSelfHosted
}

// internalCIDRs is the hosts.internal_cidrs line of an air-gapped leg.
func (k *kindEnv) internalCIDRs() string {
	if k.p.Network != networkNoEgress {
		return ""
	}
	nets := k.p.InternalCIDRs
	if k.p.Cluster == clusterKind {
		nets = []string{k.subnet(true), "10.244.0.0/16", "10.96.0.0/12"} // kind's network, pods, services
	}
	return "  internal_cidrs: [" + strings.Join(nets, ", ") + "]\n"
}

// subnet is the docker network's IPv4 (or IPv6) subnet, "" if it has none.
func (k *kindEnv) subnet(v4 bool) string {
	for _, s := range strings.Fields(k.must(time.Minute, "docker", "network", "inspect", k.network, "-f", `{{range .IPAM.Config}}{{.Subnet}} {{end}}`)) {
		if is4, err := isIPv4CIDR(s); err == nil && is4 == v4 {
			return s
		}
	}
	if v4 {
		k.t.Fatalf("docker network %s has no IPv4 subnet", k.network)
	}
	return ""
}

// isIPv4CIDR reports whether s is an IPv4 CIDR.
func isIPv4CIDR(s string) (bool, error) {
	ip, _, err := net.ParseCIDR(s)
	if err != nil {
		return false, err
	}
	return ip.To4() != nil, nil
}

// keycloakHost is the hosts.keycloak line: only with the bundled Keycloak
// (the decisions file refuses it otherwise).
func (k *kindEnv) keycloakHost() string {
	if k.p.Deps == depsBundled {
		return "  keycloak: id.kind.test\n"
	}
	return ""
}

// idpDecisions is the idp section: the bundled Keycloak, or (brought) a
// SAML IdP by metadata (the bundled Keycloak needs the bundled PostgreSQL).
func (k *kindEnv) idpDecisions(dir string) string {
	if k.p.Deps == depsBundled {
		return "idp:\n  kind: keycloak\n  name: Bundled Keycloak\n  domains: [example.com]\n"
	}
	key, err := samltest.NewKey("idp.kind.test")
	if err != nil {
		k.t.Fatal(err)
	}
	md := `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.kind.test/saml">
<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(key.Cert.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.kind.test/sso"/>
</md:IDPSSODescriptor></md:EntityDescriptor>
`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		k.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "idp-metadata.xml"), []byte(md), 0o600); err != nil {
		k.t.Fatal(err)
	}
	return "idp:\n  kind: saml\n  name: Test SAML IdP\n  metadata_file: idp-metadata.xml\n  domains: [example.com]\n"
}

// dependencyDecisions is the key_store, tls and dependencies sections
// (collector excepted).
func (k *kindEnv) dependencyDecisions() string {
	if k.p.Deps == depsBundled && !k.p.bundledOpenBao() {
		return `key_store:
  kind: kubernetes-secrets
tls:
  issuer: installation-ca
dependencies:
  postgres:
    bundled: true
  nats:
    bundled: true
  object_store:
    bundled: true
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
  keycloak:
    bundled: true
`
	}
	if k.p.Deps == depsBundled {
		return `key_store:
  kind: openbao
tls:
  issuer: installation-ca
dependencies:
  postgres:
    bundled: true
  nats:
    bundled: true
  object_store:
    bundled: true
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
  keycloak:
    bundled: true
  openbao:
    bundled: true
    unseal:
      shamir:
        shares: 3
        threshold: 2
        custodians: [../custodians/share-1, ../custodians/share-2, ../custodians/share-3]
`
	}
	b := k.brought
	return `key_store:
  kind: kubernetes-secrets
tls:
  issuer: installation-ca
dependencies:
  postgres:
    host: ` + b.pgHost + `
    port: 5432
    database: fair
    admin_user: postgres
    admin_password_file: brought/pg-password
    ca_file: brought/ca.pem
  nats:
    bundled: true
  object_store:
    endpoint: https://` + b.s3Host + `
    region: us-east-1
    access_key_file: brought/s3-access-key
    secret_key_file: brought/s3-secret-key
    ca_file: brought/ca.pem
    create_buckets: true
    audit_bucket: fair-audit
    report_bucket: fair-reports
    worm_bucket: fair-audit-worm
  keycloak:
    bundled: false
  openbao:
    bundled: false
`
}

// broughtDeps are the brought PostgreSQL and object store.
type broughtDeps struct {
	pgHost, s3Host string
	pgPassword     string
	ca             *x509.CertPool
}

// startBrought runs PostgreSQL 16 (TLS 1.2+, pg_hba refusing plaintext,
// SCRAM) and versitygw (TLS on 443, versioning; buckets with Object Lock
// created by the install) beside the cluster: on kind's network, or
// published on this host's address for an existing cluster. Their
// certificates name the addresses the pods use, from a throwaway CA.
func (k *kindEnv) startBrought() *broughtDeps {
	t := k.t
	files := filepath.Join(k.tmp, "install", "brought") // the decisions' files
	certs := filepath.Join(k.tmp, "brought-certs")      // mounted by the containers
	for _, d := range []string{files, certs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(certs, 0o755); err != nil { // #nosec G302 -- read by the containers' users
		t.Fatal(err)
	}
	random := func() string {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	pw, access, secret := random(), "fairkind"+random()[:8], random()
	write := func(dir, name, v string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(files, "pg-password", pw, 0o600)
	write(files, "s3-access-key", access, 0o600)
	write(files, "s3-secret-key", secret, 0o600)
	write(certs, "pg-password", pw, 0o644)
	write(certs, "s3-access-key", access, 0o644)
	write(certs, "s3-secret-key", secret, 0o644)
	write(certs, "pg_hba.conf", "local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n", 0o644)

	pg, s3 := k.name+"-pg", k.name+"-s3"
	t.Cleanup(func() {
		if os.Getenv("FAIR_KIND_KEEP") != "1" {
			_, _ = k.cmd(time.Minute, "docker", "rm", "-f", pg, s3)
		}
	})
	publish := func(port string) []string {
		if k.p.HostAddress == "" {
			return nil
		}
		return []string{"-p", port + ":" + port}
	}
	wait := `while [ ! -f /certs/ready ]; do sleep 1; done; `
	args := append([]string{"run", "-d", "--name", pg, "--network", k.network}, publish("5432")...)
	args = append(args, "-e", "POSTGRES_PASSWORD_FILE=/certs/pg-password", "-e", "POSTGRES_DB=fair", "-v", certs+":/certs:ro", "--entrypoint", "sh", broughtPostgresImage, "-c",
		wait+`mkdir -p /etc/pgtls && cp /certs/tls.crt /certs/tls.key /certs/pg_hba.conf /etc/pgtls/ && chown -R postgres:postgres /etc/pgtls && chmod 600 /etc/pgtls/tls.key &&
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/etc/pgtls/tls.crt -c ssl_key_file=/etc/pgtls/tls.key -c ssl_min_protocol_version=TLSv1.2 -c ssl_ciphers=ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384 -c hba_file=/etc/pgtls/pg_hba.conf`)
	k.must(10*time.Minute, "docker", args...)
	args = append([]string{"run", "-d", "--name", s3, "--network", k.network}, publish("443")...)
	args = append(args, "-v", certs+":/certs:ro", "--entrypoint", "sh", broughtS3Image, "-c",
		wait+`export ROOT_ACCESS_KEY="$(cat /certs/s3-access-key)" ROOT_SECRET_KEY="$(cat /certs/s3-secret-key)"; mkdir -p /tmp/gw /tmp/ver &&
exec versitygw --port :443 --cert /certs/tls.crt --key /certs/tls.key posix --versioning-dir /tmp/ver /tmp/gw`)
	k.must(10*time.Minute, "docker", args...)

	b := &broughtDeps{pgPassword: pw, pgHost: k.p.HostAddress, s3Host: k.p.HostAddress}
	var ips []net.IP
	if b.pgHost == "" {
		ip := func(c string) string {
			return k.must(time.Minute, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "`+k.network+`").IPAddress}}`, c)
		}
		b.pgHost, b.s3Host = ip(pg), ip(s3)
	}
	for _, h := range []string{b.pgHost, b.s3Host, "127.0.0.1"} {
		if a := net.ParseIP(h); a != nil {
			ips = append(ips, a)
		}
	}
	caPEM, crt, key := testServerCert(t, ips)
	write(files, "ca.pem", caPEM, 0o600)
	write(certs, "tls.crt", crt, 0o644)
	write(certs, "tls.key", key, 0o644)
	write(certs, "ready", "", 0o644)
	b.ca = x509.NewCertPool()
	b.ca.AppendCertsFromPEM([]byte(caPEM))

	// Ready: PostgreSQL accepts connections and the store completes a
	// TLS handshake with the certificate.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		_, errPG := k.cmd(time.Minute, "docker", "exec", pg, "pg_isready", "-U", "postgres", "-h", "127.0.0.1")
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: b.ca}}
		c, errS3 := d.DialContext(dctx, "tcp", net.JoinHostPort(b.s3Host, "443"))
		cancel()
		if errS3 == nil {
			_ = c.Close()
		}
		if errPG == nil && errS3 == nil {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := k.cmd(time.Minute, "docker", "logs", "--tail", "50", s3)
			t.Fatalf("brought dependencies not ready: postgres %v, store %v\n%s", errPG, errS3, logs)
		}
		time.Sleep(2 * time.Second)
	}
	return b
}

// testServerCert is a throwaway CA and a server certificate for ips.
func testServerCert(t *testing.T, ips []net.IP) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fair-install-matrix-ca"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(7 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fair-install-matrix"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(7 * 24 * time.Hour), IPAddresses: ips, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", der), enc("EC PRIVATE KEY", kb)
}

// adminConn connects to the installation's database as its administrator:
// the bundled one's superuser, or the brought one's admin user.
func (k *kindEnv) adminConn(ctx context.Context, kube *provisionpkg.Kube) *pgx.Conn {
	if k.brought == nil {
		return k.superuser(ctx, kube)
	}
	cfg, _ := pgx.ParseConfig("")
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = k.brought.pgHost, 5432, "postgres", k.brought.pgPassword, "fair"
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: k.brought.ca, ServerName: k.brought.pgHost}
	cfg.Fallbacks = nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		k.t.Fatal(err)
	}
	return c
}

// blockEgress rejects every connection from the cluster (kind's network,
// or an existing cluster's pods) to an address outside the private
// ranges, as an air-gapped site's perimeter does, until the test ends.
// Linux with sudo only (the CI runners).
func (k *kindEnv) blockEgress() {
	t := k.t
	// kind: docker's DOCKER-USER chain for kind's network (its nodes' and
	// pods' traffic leaves through it). An existing cluster: the raw table,
	// before the network plugin's own forwarding rules can accept a pod's
	// connection (raw has no connection tracking yet, so nothing but the
	// pods' new connections out is seen there: nothing comes in from
	// outside the private ranges).
	table, chain, target := "filter", "DOCKER-USER", "REJECT"
	sources := map[bool]string{}
	if k.p.Cluster == clusterKind {
		sources[true], sources[false] = k.subnet(true), k.subnet(false)
	} else {
		table, chain, target = "raw", "PREROUTING", "DROP"
		sources[true] = k.p.PodCIDR
	}
	const own = "FAIR-NOEGRESS"
	for _, v4 := range []bool{true, false} {
		src := sources[v4]
		if src == "" {
			continue
		}
		ipt := "iptables"
		if !v4 {
			ipt = "ip6tables"
		}
		k.must(time.Minute, "sudo", ipt, "-t", table, "-N", own)
		if table == "filter" {
			k.must(time.Minute, "sudo", ipt, "-t", table, "-A", own, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN")
		}
		for _, r := range privateRanges[v4] {
			k.must(time.Minute, "sudo", ipt, "-t", table, "-A", own, "-d", r, "-j", "RETURN")
		}
		k.must(time.Minute, "sudo", ipt, "-t", table, "-A", own, "-j", target)
		k.must(time.Minute, "sudo", ipt, "-t", table, "-I", chain, "1", "-s", src, "-j", own)
		t.Cleanup(func() {
			_, _ = k.cmd(time.Minute, "sudo", ipt, "-t", table, "-D", chain, "-s", src, "-j", own)
			_, _ = k.cmd(time.Minute, "sudo", ipt, "-t", table, "-F", own)
			_, _ = k.cmd(time.Minute, "sudo", ipt, "-t", table, "-X", own)
		})
	}
	// The block holds: a node cannot reach a public address.
	if k.p.Cluster == clusterKind {
		if out, err := k.cmd(time.Minute, "docker", "exec", k.name+"-control-plane", "bash", "-c", "timeout 10 bash -c '</dev/tcp/1.1.1.1/443'"); err == nil {
			t.Fatalf("the egress block does not hold: a node reached 1.1.1.1:443\n%s", out)
		}
	}
}

// recordTimings writes the leg's timings and fails a leg over an NFR.
func (k *kindEnv) recordTimings() {
	t, tm := k.t, k.timings
	rec := map[string]any{"leg": k.p.Leg, "distribution": k.p.Distribution, "kubernetes": k.p.Minor, "dependencies": k.p.Deps, "network": k.p.Network,
		"preflight_seconds": int(tm.Preflight.Seconds()), "preflight_nfr_seconds": int(nfrPreflight.Seconds()),
		"install_seconds": int(tm.Install.Seconds()), "install_nfr_seconds": int(nfrInstall.Seconds())}
	t.Logf("timings (%s): preflight %s (NFR %s), install %s (NFR %s)", k.p.Leg, tm.Preflight.Round(time.Second), nfrPreflight, tm.Install.Round(time.Second), nfrInstall)
	if k.p.Timings != "" {
		b, _ := json.Marshal(rec)
		if err := os.WriteFile(k.p.Timings, append(b, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	}
	if tm.Preflight > nfrPreflight {
		t.Errorf("the preflight took %s, over the NFR's %s", tm.Preflight.Round(time.Second), nfrPreflight)
	}
	if tm.Install > nfrInstall {
		t.Errorf("the install took %s, over the NFR's %s", tm.Install.Round(time.Second), nfrInstall)
	}
}

// F-014 T-33 (F-014-AC-05; design §3.17, §7): TestSTRIDEF014NoEgress. With
// every connection from the cluster to an address outside the private
// ranges rejected, the release installs in mode air-gapped from the
// air-gap package alone, and: preflight's no_egress check finds no egress
// path in the release (NetworkPolicies, proxies); the install-time network
// probe's egress pod cannot connect out; and every container of the
// release runs an image from the installation's registry. Opt-in as
// TestInstallKind (FAIR_TEST_INSTALL_KIND=1; the install matrix's
// no-egress legs, and install-matrix-pr); the other parameters come from
// the environment (paramsFromEnv).
func TestSTRIDEF014NoEgress(t *testing.T) {
	if os.Getenv("FAIR_TEST_INSTALL_KIND") != "1" {
		t.Skip("FAIR_TEST_INSTALL_KIND=1 runs the air-gapped install with no egress (needs docker, kind, Linux and sudo)")
	}
	p := paramsFromEnv(t)
	p.Network = networkNoEgress
	res := installKind(t, p)
	if t.Failed() {
		t.FailNow()
	}
	ctx := context.Background()

	// Preflight: the release opens no egress path.
	found := false
	for _, c := range res.Preflight.Checks {
		if c.ID != "no_egress" {
			continue
		}
		found = true
		if c.Result == preflight.ResultError || c.Result == preflight.ResultNotApplicable {
			t.Errorf("no_egress: %s %s", c.Result, c.Error)
		}
		for _, f := range c.Findings {
			if !f.NotAssessed {
				t.Errorf("no_egress: %s: %s", f.Subject, f.Detail)
			}
		}
	}
	if !found {
		t.Error("the air-gapped preflight did not run no_egress")
	}

	// The probe's egress pod cannot connect out.
	o, err := provisionpkg.NetworkProbe(res.Kube, res.Release, "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	pr, err := preflight.RunNetworkProbe(ctx, *o, preflight.ModeAirGapped)
	if err != nil {
		t.Fatalf("network probe: %v", err)
	}
	if !pr.EgressTried || pr.EgressReached || len(pr.Leftovers) > 0 {
		t.Errorf("network probe: %+v", pr)
	}

	// Every container's image is the installation registry's.
	restCfg, err := clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	reg := res.Decisions.Registry + "/"
	n := 0
	for _, ns := range kindNamespaces {
		pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, pod := range pods.Items {
			for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
				n++
				if !strings.HasPrefix(c.Image, reg) {
					t.Errorf("%s/%s container %s: image %s is not from %s", ns, pod.Name, c.Name, c.Image, reg)
				}
			}
		}
	}
	if n < 10 {
		t.Errorf("only %d containers found", n)
	}
	t.Logf("no egress: %d containers from %s; probe %v", n, reg, pr.Steps)
}

// The kind legs cover exactly the Kubernetes minors deploy/platforms.json
// names as tested (OQ14: the three newest), and the default node image is
// the newest of them.
func TestKindNodeImagesCoverPlatforms(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "platforms.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pl struct {
		Kubernetes struct {
			Tested []string `json:"tested"`
		} `json:"kubernetes"`
	}
	if err := json.Unmarshal(b, &pl); err != nil {
		t.Fatal(err)
	}
	got := sortedMinors()
	want := slices.Clone(pl.Kubernetes.Tested)
	slices.SortFunc(want, func(a, b string) int { return minorOf(a) - minorOf(b) })
	if !slices.Equal(got, want) {
		t.Fatalf("kind node images for %v, platforms.json tests %v", got, want)
	}
	for m, img := range kindNodeImages {
		if !strings.HasPrefix(img, "kindest/node:v"+m+".") || !strings.Contains(img, "@sha256:") {
			t.Errorf("%s: %s", m, img)
		}
	}
	if newest := want[len(want)-1]; !strings.HasPrefix(kindNodeImage, "kindest/node:v"+newest+".") {
		t.Errorf("the default node image %s is not of the newest tested minor %s", kindNodeImage, newest)
	}
	// The workflow's kind legs name the same minors.
	wf, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "install-matrix.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wf), "kubernetes: ["+strings.Join(quoteAll(want), ", ")+"]") {
		t.Errorf("install-matrix.yml's kind legs do not name kubernetes: [%s]", strings.Join(quoteAll(want), ", "))
	}
}

func quoteAll(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = strconv.Quote(v)
	}
	return out
}

func minorOf(v string) int {
	_, m, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(m)
	return n
}
