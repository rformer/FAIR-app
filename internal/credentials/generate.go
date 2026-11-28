package credentials

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"
)

// Every credential comes from crypto/rand, which with GOFIPS140=v1.0.0 is
// the FIPS 140-3 module's DRBG; every key pair is ECDSA P-256 (FIPS 186-5),
// except the NATS NKEYs, which NATS defines as Ed25519 (also FIPS 186-5,
// in the module).

// SecretBytes is the random bytes in each generated password and secret.
const SecretBytes = 32

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return b
}

// password is 32 random bytes as base64url text (43 characters): what a
// role password, a store secret key or a Keycloak secret is.
func password() []byte { return []byte(base64.RawURLEncoding.EncodeToString(random(SecretBytes))) }

// secretFile is a 32-byte key as base64url text and a newline, the form of
// the keys package's secrets (AES-256 keys, peppers).
func secretFile() []byte { return append(password(), '\n') }

// accessKeyID is an S3 access key id: 20 characters of base32 (100 random
// bits; the id names an account, the secret key authenticates it).
func accessKeyID() []byte {
	return []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random(13))[:20])
}

// secretAccessKey is an S3 secret access key: 30 random bytes, base64url
// (40 characters).
func secretAccessKey() []byte { return []byte(base64.RawURLEncoding.EncodeToString(random(30))) }

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func privatePEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func publicPEM(k *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// keyID is a public key's id as F-015's exports name it (posture.KeyID):
// the SHA-256 of its DER, hex.
func keyID(k *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(der)
	return hex.EncodeToString(d[:]), nil
}

// parsePrivatePEM reads a PKCS#8 ECDSA P-256 key.
func parsePrivatePEM(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("credentials: not a PKCS#8 private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("credentials: not a PKCS#8 private key")
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("credentials: not an ECDSA P-256 key")
	}
	return ek, nil
}

// Validity of the installation CA and the certificates it issues. Leaf
// certificates follow the engine channel's 397 days (keys.EngineCertValidity);
// renewing them is an upgrade step.
const (
	CAValidity   = 10 * 365 * 24 * time.Hour
	LeafValidity = 397 * 24 * time.Hour
)

// CA is the installation CA (design §3.6): an ECDSA P-256 key and a
// self-signed certificate allowed to issue end-entity certificates only.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	PEM  []byte // the certificate
}

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)) }

// NewCA creates an installation CA.
func NewCA(now time.Time) (*CA, error) {
	k, err := newKey()
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "FAIR Risk Platform installation CA", Organization: []string{"FAIR Risk Platform"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: k, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// LoadCA reads a CA from its certificate and key PEM.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("credentials: the installation CA's certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := parsePrivatePEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || !k.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("credentials: the installation CA's key does not match its certificate")
	}
	return &CA{Cert: cert, Key: k, PEM: pem.EncodeToMemory(blk)}, nil
}

// Fingerprint is the CA certificate's SHA-256, hex.
func (ca *CA) Fingerprint() string {
	d := sha256.Sum256(ca.Cert.Raw)
	return hex.EncodeToString(d[:])
}

// LeafSpec is a certificate to issue.
type LeafSpec struct {
	CommonName string
	DNSNames   []string
	IPs        []string
	URIs       []string
	Server     bool // server authentication
	Client     bool // client authentication
}

// Issue creates a key and a certificate for spec; it returns both as PEM.
func (ca *CA) Issue(spec LeafSpec, now time.Time) (certPEM, keyPEM []byte, err error) {
	if !spec.Server && !spec.Client {
		return nil, nil, errors.New("credentials: a certificate is for a server, a client or both")
	}
	k, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	t := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: spec.CommonName, Organization: []string{"FAIR Risk Platform"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(LeafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		DNSNames:              spec.DNSNames,
	}
	if spec.Server {
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if spec.Client {
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	for _, s := range spec.IPs {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, nil, fmt.Errorf("credentials: %q is not an IP address", s)
		}
		t.IPAddresses = append(t.IPAddresses, ip)
	}
	for _, s := range spec.URIs {
		u, err := url.Parse(s)
		if err != nil {
			return nil, nil, err
		}
		t.URIs = append(t.URIs, u)
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.Cert, &k.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	kp, err := privatePEM(k)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), kp, nil
}
