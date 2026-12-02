package credentials

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// F-014 T-18d (design §3.6): the clients of the bundled NATS and object
// store find the CA their servers' certificates chain to beside their
// credentials (ca.crt, read through FAIR_NATS_CA_FILE and
// FAIR_*_STORE_CA_FILE): the installation CA; a brought store's ca_file
// when the decisions name one, none otherwise (the system roots).
func TestClientCAs(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	deliver(t, Stores{Secrets: m}, decisions(t, bundledDoc(t)))
	ca, _, _ := m.GetSecret(ctx, NSPlatform, "fair-installation-ca")
	if len(ca.Data["ca.crt"]) == 0 {
		t.Fatal("no installation CA")
	}
	for _, name := range []string{"posture-nats", "iam-worker-nats", "audit-store", "report-store", "audit-worm"} {
		s, ok, _ := m.GetSecret(ctx, NSPlatform, name)
		if !ok {
			t.Errorf("%s missing", name)
			continue
		}
		if !bytes.Equal(s.Data["ca.crt"], ca.Data["ca.crt"]) {
			t.Errorf("%s: ca.crt is not the installation CA", name)
		}
	}

	brought := func(caFile string) *Secret {
		doc := strings.Replace(bundledDoc(t), "  object_store:\n    bundled: true\n",
			"  object_store:\n    endpoint: https://s3.example.com\n    region: us-east-1\n    access_key_file: secrets/s3-access-key\n    secret_key_file: secrets/s3-secret-key\n"+caFile, 1)
		d := decisions(t, doc)
		if caFile != "" {
			if err := os.WriteFile(d.Path("certs/postgres-ca.pem"), []byte("-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m := NewMemoryStore()
		deliver(t, Stores{Secrets: m}, d)
		s, ok, _ := m.GetSecret(ctx, NSPlatform, "audit-store")
		if !ok {
			t.Fatal("audit-store missing")
		}
		return &s
	}
	if s := brought(""); s.Data["ca.crt"] != nil {
		t.Error("a brought store without ca_file has a CA file")
	}
	if s := brought("    ca_file: certs/postgres-ca.pem\n"); !bytes.Contains(s.Data["ca.crt"], []byte("MIIC")) {
		t.Errorf("a brought store's ca_file is not delivered: %q", s.Data["ca.crt"])
	}
}
