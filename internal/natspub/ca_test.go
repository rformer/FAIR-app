package natspub

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// F-014 T-18d (design §3.6): the NATS client trusts the CA of
// FAIR_NATS_CA_FILE (the installation CA for the bundled NATS), still
// verifying the server's certificate, at TLS 1.2 or later.
func TestCAFile(t *testing.T) {
	ca, leaf := testPKI(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.crt")
	if err := os.WriteFile(empty, []byte("no certificate"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A server that sends NATS's INFO (TLS required), then answers the TLS
	// handshake with a certificate from the test CA, and reports whether the
	// client completed it.
	serve := func(t *testing.T) (string, <-chan error) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		done := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = c.Write([]byte(`INFO {"server_id":"test","version":"2.10.0","proto":1,"tls_required":true,"max_payload":1048576}` + "\r\n"))
			s := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}})
			_ = s.SetDeadline(time.Now().Add(10 * time.Second))
			err = s.HandshakeContext(context.Background())
			if err == nil {
				_, _ = bufio.NewReader(s).ReadString('\n') // the client's CONNECT
			}
			done <- err
		}()
		return "tls://" + ln.Addr().String(), done
	}
	connect := func(url, caFile string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		p, err := Connect(ctx, Options{Env: "production", URL: url, CAFile: caFile, Name: "test"})
		if err == nil {
			p.Close()
		}
		return err
	}

	t.Run("trusted", func(t *testing.T) {
		url, done := serve(t)
		_ = connect(url, caFile) // the fake server never answers PING
		if err := <-done; err != nil {
			t.Errorf("handshake with the CA file: %v", err)
		}
	})
	t.Run("system roots", func(t *testing.T) {
		url, done := serve(t)
		_ = connect(url, "")
		if err := <-done; err == nil {
			t.Error("the system roots accepted the test CA's certificate")
		}
	})
	for name, f := range map[string]string{"missing": filepath.Join(dir, "none.crt"), "no certificate": empty} {
		t.Run(name, func(t *testing.T) {
			if err := connect("tls://127.0.0.1:1", f); err == nil || !strings.Contains(err.Error(), "CA file") {
				t.Errorf("err = %v", err)
			}
		})
	}
	if err := connect("nats://127.0.0.1:1", caFile); err == nil {
		t.Error("a CA file with a plaintext URL was accepted")
	}
}

func testPKI(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "nats"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
