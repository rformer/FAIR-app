package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"

	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-22 (AC-24, AC-26; design §3.9): the server's licence gate. Only
// a gated operation in the limited state answers 409 license_limited;
// health, other operations and other states pass; the installation's state
// is answered first; a failed read refuses nothing unless the last state
// read was limited.
func TestLicenseGateMiddleware(t *testing.T) {
	s := New(Options{Addr: "127.0.0.1:0", Plaintext: true})
	reached := 0
	s.Mux().HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { reached++; w.WriteHeader(http.StatusNoContent) })
	call := func(method, path string) (int, map[string]string) {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), method, path, nil))
		var m map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	if code, _ := call("POST", "/api/v1/scenarios"); code != http.StatusNoContent {
		t.Fatalf("without a gate: %d", code)
	}
	state := license.StateValid
	var readErr error
	s.UseLicenseGate(func(context.Context) (license.State, error) { return state, readErr })
	if code, _ := call("POST", "/api/v1/scenarios"); code != http.StatusNoContent {
		t.Fatalf("valid: %d", code)
	}
	state = license.StateLimited
	for _, p := range []string{"/api/v1/scenarios", "/api/v1//scenarios", "/api/v1/analyses/runs/42/reproduce", "/api/v1/imports/x/../y/batches"} {
		code, body := call("POST", p)
		if code != http.StatusConflict || body["error"] != license.ErrorLimited || body["detail"] == "" {
			t.Errorf("limited, POST %s: %d %v", p, code, body)
		}
	}
	reached = 0
	for _, c := range [][2]string{{"GET", "/api/v1/scenarios"}, {"PUT", "/api/v1/scenarios/1"}, {"POST", "/api/v1/acceptances"}, {"GET", "/healthz"},
		{"POST", "/api/v1/register/rollups"}, {"POST", "/api/v1/register/risks/1/adopt"}} {
		if code, _ := call(c[0], c[1]); code != http.StatusNoContent && c[1] != "/healthz" {
			t.Errorf("limited, %s %s: %d", c[0], c[1], code)
		}
	}
	if reached != 5 {
		t.Errorf("reached the handler %d times", reached)
	}
	// The installation's state comes first.
	s.UseInstallState(func(context.Context) (string, error) { return StateClosed, nil }, InstallStateTTL)
	if code, body := call("POST", "/api/v1/scenarios"); code != http.StatusServiceUnavailable || body["error"] != "installation_closed" {
		t.Errorf("closed: %d %v", code, body)
	}
	s.UseInstallState(func(context.Context) (string, error) { return StateOpen, nil }, InstallStateTTL)
	// A failed read: the last state read decides; none, nothing is refused.
	readErr = errors.New("database down")
	if code, _ := call("POST", "/api/v1/controls"); code != http.StatusConflict {
		t.Errorf("failed read after limited: %d", code)
	}
	state = ""
	if code, _ := call("POST", "/api/v1/controls"); code != http.StatusNoContent {
		t.Errorf("failed read, nothing known: %d", code)
	}
}

// oq9 is OQ9's list (requirements, resolved 2026-11-26; design §3.9,
// D-OQ5), operation by operation, with the contract declaring each: new
// simulation runs and reproductions; creating scenarios, library entries,
// controls and register risks; imports and connector runs; new report
// schedules. New versions of existing items, the register's exposure
// aggregates and roll-ups, acceptances, reports and exports continue.
var oq9 = map[string]string{
	"POST /api/v1/analyses/runs":                 "analysis.yaml",
	"POST /api/v1/analyses/runs/{id}/reproduce":  "analysis.yaml",
	"POST /api/v1/scenarios":                     "risk.yaml",
	"POST /api/v1/library":                       "risk.yaml",
	"POST /api/v1/library/starter/{key}/copy":    "risk.yaml",
	"POST /api/v1/controls":                      "risk.yaml",
	"POST /api/v1/risk/imports":                  "risk.yaml",
	"POST /api/v1/register/risks":                "register.yaml",
	"POST /api/v1/imports/{integration}/batches": "import.yaml",
	"POST /api/v1/register/imports":              "import.yaml",
	"POST /api/v1/integrations/{id}/run":         "integrate.yaml",
	"POST /api/v1/reports/schedules":             "report.yaml",
}

// securityContracts are the services the licence never gates (design
// §3.9): sign-in, sessions, IdPs, SCIM, users, roles, access, break-glass,
// the audit trail, posture and exceptions, notifications.
var securityContracts = []string{"iam.yaml", "gateway.yaml", "posture.yaml", "audit.yaml", "notify.yaml"}

// securityPermissions are permission families no gated operation may need.
var securityPermissions = regexp.MustCompile(`\b(auth|user|group|role|access|access_review|idp|scim|banner|breakglass|service_account|bu|entitlement|audit|settings|posture|drift|exception|deployment_exception|license|notification|acceptance|approval|sod)\.`)

type contractOp struct {
	Gated       any                  `yaml:"x-license-gated"`
	Permission  string               `yaml:"x-permission"`
	AuditEvents []string             `yaml:"x-audit-events"`
	Responses   map[string]yaml.Node `yaml:"responses"`
}

// TestLicenseNeverGatesSecurity (AC-24; design §3.9, §7 S/E): over every
// OpenAPI contract, the operations marked x-license-gated are exactly OQ9's
// list and license.GatedOperations; none is in the iam, gateway, posture,
// audit or notify contracts; each is a POST that documents 409 and records
// only risk-data events (or the integration's own bookkeeping) and needs no
// security permission; and the middleware, in the limited state, refuses
// exactly those operations and passes every other operation of every
// contract to its handler.
func TestLicenseNeverGatesSecurity(t *testing.T) {
	files, err := filepath.Glob("../../api/openapi/*.yaml")
	if err != nil || len(files) < 14 {
		t.Fatalf("contracts: %v %v", files, err)
	}
	catalog, err := audit.DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	type op struct{ method, path, file string }
	var all []op
	declared := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- the repository's contracts
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Paths map[string]map[string]yaml.Node `yaml:"paths"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		name := filepath.Base(f)
		for p, item := range doc.Paths {
			for method, node := range item {
				if !slices.Contains([]string{"get", "put", "post", "delete", "patch", "head", "options"}, method) {
					continue
				}
				var o contractOp
				if err := node.Decode(&o); err != nil {
					t.Fatalf("%s %s %s: %v", name, method, p, err)
				}
				m := strings.ToUpper(method)
				key := m + " " + p
				all = append(all, op{m, p, name})
				if o.Gated == nil {
					continue
				}
				if o.Gated != true {
					t.Errorf("%s %s: x-license-gated %v", name, key, o.Gated)
					continue
				}
				declared[key] = name
				if slices.Contains(securityContracts, name) {
					t.Errorf("%s %s: gated in a security service's contract", name, key)
				}
				if m != "POST" {
					t.Errorf("%s %s: only creations are gated", name, key)
				}
				if _, ok := o.Responses["409"]; !ok {
					t.Errorf("%s %s: does not document 409 license_limited", name, key)
				}
				if securityPermissions.MatchString(o.Permission) {
					t.Errorf("%s %s: needs a security permission (%s)", name, key, o.Permission)
				}
				for _, ev := range o.AuditEvents {
					e, ok := catalog.Entries[ev]
					switch {
					case !ok:
						t.Errorf("%s %s: event %s not in the catalog", name, key, ev)
					case e.Category == "risk_data":
					case e.Category == "configuration" && strings.HasPrefix(ev, "integration."):
						// The integration's own bookkeeping: the register import's file
						// integration, a manual run's request (F-011).
					default:
						t.Errorf("%s %s: records %s (category %s), a security event", name, key, ev, e.Category)
					}
				}
			}
		}
	}
	if len(all) < 300 {
		t.Fatalf("only %d operations read", len(all))
	}
	var lib []string
	for _, g := range license.GatedOperations {
		lib = append(lib, g.Method+" "+g.Path)
	}
	sort.Strings(lib)
	want := keys(oq9)
	if got := keys(declared); !slices.Equal(got, want) {
		t.Errorf("x-license-gated in the contracts\n %v\nOQ9\n %v", got, want)
	}
	if !slices.Equal(lib, want) {
		t.Errorf("license.GatedOperations\n %v\nOQ9\n %v", lib, want)
	}
	for k, f := range declared {
		if oq9[k] != f {
			t.Errorf("%s: declared in %s, expected in %s", k, f, oq9[k])
		}
	}

	// The middleware over every operation of every contract, limited.
	reached := false
	h := LicenseGate(func(context.Context) (license.State, error) { return license.StateLimited, nil })(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true; w.WriteHeader(http.StatusNoContent) }))
	param := regexp.MustCompile(`\{[^}]+\}`)
	for _, o := range all {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), o.method, param.ReplaceAllString(o.path, "3f2a"), nil))
		_, gated := oq9[o.method+" "+o.path]
		if gated != (rec.Code == http.StatusConflict) || gated == reached {
			t.Errorf("%s %s %s: %d (gated %v)", o.file, o.method, o.path, rec.Code, gated)
		}
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
