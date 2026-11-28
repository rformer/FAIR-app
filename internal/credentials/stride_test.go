package credentials

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/installer"
)

// configMaps is the cluster's ConfigMaps (installer.ConfigMaps).
type configMaps struct{ data map[string]map[string]string }

func (c *configMaps) GetConfigMap(_ context.Context, ns, name string) (map[string]string, bool, error) {
	d, ok := c.data[ns+"/"+name]
	return d, ok, nil
}

func (c *configMaps) ApplyConfigMap(_ context.Context, ns, name string, _, data map[string]string) error {
	c.data[ns+"/"+name] = data
	return nil
}

// sqlRecorder is the administrator's connection: it records the SQL and
// its arguments, and answers the role checks as a compliant server would.
type sqlRecorder struct{ sent []string }

func (r *sqlRecorder) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	b, _ := json.Marshal(args)
	r.sent = append(r.sent, sql, string(b))
	return pgconn.CommandTag{}, nil
}

func (r *sqlRecorder) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	b, _ := json.Marshal(args)
	r.sent = append(r.sent, sql, string(b))
	return nil, errCheckSkipped
}

var errCheckSkipped = &pgconn.PgError{Code: "XX000", Message: "check skipped"}

// TestSTRIDEF014NoSecrets (design §7, I: generated credentials leak through
// output, values, Helm records, ConfigMaps, reports or logs): the
// credentials and database steps of an install, for both key stores, with
// every dependency bundled and with brought ones. Every generated secret
// value, in every encoding it could be printed in (as is, base64 standard
// and URL, hex, a PEM key's body), is searched for in: stdout and stderr in
// text and JSON, the install log, the fair-install ConfigMap, the chart
// values, the credentials summary (the install report's section) and every
// statement and argument sent to PostgreSQL (role passwords travel as
// SCRAM-SHA-256 verifiers only). None may be found. The Helm release record
// is T-18's (TestInstallKind runs the same scan over a kind install with
// ScanForSecrets).
func TestSTRIDEF014NoSecrets(t *testing.T) {
	for name, doc := range map[string]string{"bundled, Kubernetes Secrets": bundledDoc(t), "brought, OpenBao": exampleDoc(t)} {
		t.Run(name, func(t *testing.T) {
			d := decisions(t, doc)
			store := NewMemoryStore()
			stores := Stores{Secrets: store}
			if d.KeyStore.Kind == "openbao" {
				stores.KV = store
			}
			dir := t.TempDir()
			log, err := installer.OpenLog(filepath.Join(dir, installer.LogFile))
			if err != nil {
				t.Fatal(err)
			}
			cms := &configMaps{data: map[string]map[string]string{}}
			rec := installer.NewRecorder(log, cms, nil)
			for _, s := range []installer.Step{installer.StepVerify, installer.StepDecisions, installer.StepPreflight} {
				_ = rec.Set(context.Background(), s, installer.StateRunning)
				_ = rec.Set(context.Background(), s, installer.StateDone)
			}
			var stdout, stderr, jout bytes.Buffer
			out := &installer.Output{Stdout: &stdout, Stderr: &stderr}
			sum, err := Step(context.Background(), rec, out, stores, d, t0)
			if err != nil {
				t.Fatal(err)
			}
			sql := &sqlRecorder{}
			if err := DatabaseStep(context.Background(), rec, out, stores, sql, "fair"); err == nil || !strings.Contains(err.Error(), "check skipped") {
				t.Fatalf("database step: %v", err)
			}
			// The same steps' JSON output, resumed (every entry existing).
			jo := &installer.Output{Stdout: &jout, Stderr: &stderr, JSON: true}
			sum2, err := Deliver(context.Background(), stores, d, mustPlan(t, d), t0)
			if err != nil {
				t.Fatal(err)
			}
			sum2.Print(jo)
			_ = json.NewEncoder(&jout).Encode(sum2)
			_ = log.Close()

			logText, _ := os.ReadFile(filepath.Join(dir, installer.LogFile)) // #nosec G304 -- the test's log
			values, _ := json.Marshal(installer.ChartValues(d))
			report, _ := json.Marshal(sum)
			cm, _ := json.Marshal(cms.data)
			places := map[string]string{
				"stdout": stdout.String(), "stderr": stderr.String(), "json output": jout.String(), "install log": string(logText),
				"fair-install ConfigMap": string(cm), "chart values": string(values), "install report": string(report),
				"database statements": strings.Join(sql.sent, "\n"),
			}
			if !strings.Contains(stdout.String(), "credential service-keys") || !strings.Contains(string(cm), `"credentials":"done"`) {
				t.Fatalf("the step printed or recorded nothing:\n%s\n%s", stdout.String(), cm)
			}
			if !strings.Contains(places["database statements"], "SCRAM-SHA-256$4096:") {
				t.Fatal("the database step sent no verifier")
			}
			needles := Needles(store)
			if len(needles) < 40 {
				t.Fatalf("only %d secret values found in the store", len(needles))
			}
			for where, text := range places {
				if found := ScanForSecrets(text, needles); found != "" {
					t.Errorf("%s holds a generated secret (%s)", where, found)
				}
			}
		})
	}
}

func mustPlan(t *testing.T, d *installer.Decisions) []Group {
	plan, err := Plan(d)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// Needle is a secret value to search for, with the entry it came from.
type Needle struct {
	From  string
	Value string
}

// Needles returns every secret value in a store, in every form it could
// be printed in. Public material is left out: certificates, public keys,
// pins, key ids, user names and the NATS JWTs (signed, public).
func Needles(m *MemoryStore) []Needle {
	var out []Needle
	add := func(from string, v []byte) {
		v = bytes.TrimSpace(v)
		if len(v) < 12 {
			return
		}
		for _, s := range []string{string(v), base64.StdEncoding.EncodeToString(v), base64.RawURLEncoding.EncodeToString(v), hex.EncodeToString(v)} {
			out = append(out, Needle{from, s})
		}
	}
	value := func(from, key string, v []byte) {
		switch {
		case strings.HasSuffix(key, ".id"), strings.HasSuffix(key, ".sha256"), key == "username", key == "resolver.conf", key == "access-key-id", key == "access-key":
			return
		case bytes.Contains(v, []byte("-----BEGIN NATS USER JWT-----")):
			add(from, regexp.MustCompile(`(?m)^SU[A-Z0-9]+$`).Find(v))
			return
		case bytes.Contains(v, []byte("-----BEGIN ")):
			rest := v
			for {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					return
				}
				if strings.Contains(blk.Type, "PRIVATE") {
					add(from, blk.Bytes)
					body := pem.EncodeToMemory(blk)
					lines := strings.Split(strings.TrimSpace(string(body)), "\n")
					add(from, []byte(strings.Join(lines[1:len(lines)-1], "")))
				}
			}
		}
		add(from, v)
	}
	for _, s := range m.SecretList() {
		for k, v := range s.Data {
			if strings.HasPrefix(s.Name, "fair-install-staging-") {
				continue
			}
			value(s.Namespace+"/"+s.Name+":"+k, k, v)
		}
	}
	for p, d := range m.KVList() {
		for k, v := range d {
			value(p+":"+k, k, []byte(v))
		}
	}
	return out
}

// ScanForSecrets returns which needle text holds (its entry, never the
// value), or "".
func ScanForSecrets(text string, needles []Needle) string {
	for _, n := range needles {
		if strings.Contains(text, n.Value) {
			return n.From
		}
	}
	return ""
}
