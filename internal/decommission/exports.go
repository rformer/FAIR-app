package decommission

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/audit/evidence"
)

// The final exports (design §3.14, AC-48): the whole-root risk export
// (fair.risk.v1, F-003), the register, acceptance and treatment reports as
// JSON and CSV (F-010), and the audit evidence export of the whole trail
// (F-002-AC-32).
const (
	ExportRisk  = "risk"
	ExportAudit = "audit"
)

// ReportKinds are the reports taken, each as JSON and CSV.
var ReportKinds = []string{"register", "acceptances", "treatment"}

// RequiredExports are the kinds destroy needs, verified.
var RequiredExports = func() []string {
	out := []string{ExportRisk, ExportAudit}
	for _, k := range ReportKinds {
		out = append(out, ReportKind(k, "json"), ReportKind(k, "csv"))
	}
	slices.Sort(out)
	return out
}()

// ReportKind is a report file's export kind.
func ReportKind(kind, format string) string { return "report:" + kind + ":" + format }

// FileOf is the file an export kind is kept in, in the decommissioning
// directory.
func FileOf(kind string) string {
	switch kind {
	case ExportRisk:
		return "risk-export.json"
	case ExportAudit:
		return "audit-export.zip"
	}
	parts := strings.Split(kind, ":")
	if len(parts) == 3 && parts[2] == "csv" {
		return "report-" + parts[1] + "-csv.zip"
	}
	if len(parts) == 3 {
		return "report-" + parts[1] + ".json"
	}
	return strings.NewReplacer(":", "-").Replace(kind)
}

// Status is the installation as decommissioning sees it
// (install.decommission_status()).
type Status struct {
	InstallationID string     `json:"installation_id"`
	CustomerID     string     `json:"customer_id"`
	Mode           string     `json:"mode"`
	State          string     `json:"state"`
	RootBU         string     `json:"root_bu"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	Operator       string     `json:"operator,omitempty"`
	Exports        []Export   `json:"exports"`
}

// ParseStatus reads install.decommission_status()'s document.
func ParseStatus(raw []byte) (Status, error) {
	var d struct {
		Installation *struct {
			InstallationID string `json:"installation_id"`
			CustomerID     string `json:"customer_id"`
			Mode           string `json:"mode"`
			State          string `json:"state"`
		} `json:"installation"`
		RootBU       string `json:"root_bu"`
		Decommission *struct {
			StartedAt time.Time `json:"started_at"`
			Operator  string    `json:"operator"`
		} `json:"decommission"`
		Exports []Export `json:"exports"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return Status{}, fmt.Errorf("decommission: the status: %w", err)
	}
	if d.Installation == nil {
		return Status{}, errors.New("decommission: no installation is recorded")
	}
	s := Status{InstallationID: d.Installation.InstallationID, CustomerID: d.Installation.CustomerID, Mode: d.Installation.Mode,
		State: d.Installation.State, RootBU: d.RootBU, Exports: d.Exports}
	if d.Decommission != nil {
		t := d.Decommission.StartedAt.UTC()
		s.StartedAt, s.Operator = &t, d.Decommission.Operator
	}
	return s, nil
}

// Records are the install records (app_migrator).
type Records interface {
	Status(ctx context.Context) (Status, error)
	// Start moves the installation to decommissioning (once) and records
	// install.decommission_started.
	Start(ctx context.Context, reason, operator string) error
	// Record records a verified final export (install.final_export_recorded).
	Record(ctx context.Context, e Export, detail map[string]string, operator string) error
}

// AuditExporter makes the whole trail's evidence export (as the audit
// service does, with its key and store) and reads the trail's checkpoint
// keys.
type AuditExporter interface {
	Export(ctx context.Context, w io.Writer) (id string, err error)
	Keys(ctx context.Context) (evidence.Keys, error)
}

// ExportEnv is what TakeExports runs with.
type ExportEnv struct {
	Dir      string // the decommissioning directory (0700)
	Operator string
	Reason   string
	Records  Records
	API      *API
	Audit    AuditExporter
	Now      func() time.Time
	Log      func(format string, a ...any)
}

func (e *ExportEnv) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *ExportEnv) log(f string, a ...any) {
	if e.Log != nil {
		e.Log(f, a...)
	}
}

// TakeExports starts decommissioning and takes every final export, verifying
// each before recording its digest. An export already recorded whose file
// in Dir still verifies is kept (a second run resumes).
func TakeExports(ctx context.Context, e ExportEnv) ([]Export, error) {
	if e.Records == nil || e.API == nil || e.Audit == nil || e.Dir == "" {
		return nil, errors.New("decommission: the records, the API, the audit exporter and a directory are required")
	}
	if strings.TrimSpace(e.Reason) == "" {
		return nil, errors.New("decommission: a reason is required")
	}
	if err := os.MkdirAll(e.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := e.Records.Start(ctx, e.Reason, e.Operator); err != nil {
		return nil, err
	}
	st, err := e.Records.Status(ctx)
	if err != nil {
		return nil, err
	}
	if st.State != "decommissioning" {
		return nil, fmt.Errorf("decommission: the installation is %s, not decommissioning", st.State)
	}
	keys, err := e.Audit.Keys(ctx)
	if err != nil {
		return nil, err
	}
	have := map[string]Export{}
	for _, x := range st.Exports {
		if VerifyFile(e.Dir, x, keys) == nil {
			have[x.Kind] = x
		}
	}
	var out []Export
	take := func(kind string, write func(w io.Writer) (string, error)) error {
		if x, ok := have[kind]; ok {
			e.log("%s: kept, %s (sha256 %s)", kind, x.File, x.SHA256)
			out = append(out, x)
			return nil
		}
		x, detail, err := e.write(kind, write)
		if err != nil {
			return fmt.Errorf("decommission: %s: %w", kind, err)
		}
		if err := VerifyFile(e.Dir, x, keys); err != nil {
			return err
		}
		if err := e.Records.Record(ctx, x, detail, e.Operator); err != nil {
			return err
		}
		e.log("%s: %s, %d bytes, sha256 %s, verified", kind, x.File, x.Size, x.SHA256)
		out = append(out, x)
		return nil
	}
	if err := take(ExportRisk, func(w io.Writer) (string, error) { return "", e.API.RiskExport(ctx, st.RootBU, w) }); err != nil {
		return out, err
	}
	for _, k := range ReportKinds {
		if _, j := have[ReportKind(k, "json")]; j {
			if _, c := have[ReportKind(k, "csv")]; c {
				_ = take(ReportKind(k, "json"), nil)
				_ = take(ReportKind(k, "csv"), nil)
				continue
			}
		}
		id, err := e.API.Report(ctx, k, st.RootBU)
		if err != nil {
			return out, fmt.Errorf("decommission: the %s report: %w", k, err)
		}
		for _, f := range []string{"json", "csv"} {
			delete(have, ReportKind(k, f))
			if err := take(ReportKind(k, f), func(w io.Writer) (string, error) { return id, e.API.ReportFile(ctx, id, f, w) }); err != nil {
				return out, err
			}
		}
	}
	if err := take(ExportAudit, func(w io.Writer) (string, error) { return e.Audit.Export(ctx, w) }); err != nil {
		return out, err
	}
	return out, nil
}

// write writes one export to its file in Dir (0600), returning its digest.
func (e *ExportEnv) write(kind string, write func(w io.Writer) (string, error)) (Export, map[string]string, error) {
	x := Export{Kind: kind, File: FileOf(kind)}
	p := filepath.Join(e.Dir, x.File)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- the administrator's directory
	if err != nil {
		return x, nil, err
	}
	h := sha256.New()
	n := &countWriter{w: io.MultiWriter(f, h)}
	id, err := write(n)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(p)
		return x, nil, err
	}
	x.SHA256, x.Size, x.VerifiedAt = hex.EncodeToString(h.Sum(nil)), n.n, e.now()
	detail := map[string]string{}
	if id != "" {
		detail["id"] = id
	}
	return x, detail, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// ErrExportNotVerified is returned for a final export whose file is
// missing, altered or not what its kind requires.
var ErrExportNotVerified = errors.New("decommission: a final export does not verify")

// VerifyFile checks a final export's file in dir: its size and SHA-256 as
// recorded, and its content: the audit bundle verified against the
// trail's checkpoint keys (fair-audit-verify verify-export's check,
// pinned), the risk export and JSON reports by their format, CSV reports
// as a ZIP.
func VerifyFile(dir string, x Export, keys evidence.Keys) error {
	fail := func(f string, a ...any) error {
		return fmt.Errorf("%w: %s (%s): %s", ErrExportNotVerified, x.Kind, x.File, fmt.Sprintf(f, a...))
	}
	if x.File != FileOf(x.Kind) {
		return fail("not the file of its kind")
	}
	b, err := os.ReadFile(filepath.Join(dir, x.File)) // #nosec G304 -- the administrator's directory
	if err != nil {
		return fail("%v", err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != x.SHA256 || int64(len(b)) != x.Size {
		return fail("its digest or size is not the recorded one")
	}
	switch {
	case x.Kind == ExportAudit:
		res, err := evidence.VerifyExport(bytes.NewReader(b), int64(len(b)), keys)
		if err != nil {
			return fail("%v", err)
		}
		if !res.Pinned {
			return fail("not verified against the trail's checkpoint keys")
		}
	case x.Kind == ExportRisk:
		if format(b) != "fair.risk.v1" {
			return fail("not a fair.risk.v1 file")
		}
	case strings.HasSuffix(x.Kind, ":json"):
		if format(b) != "fair.report.v1" {
			return fail("not a fair.report.v1 file")
		}
	case strings.HasSuffix(x.Kind, ":csv"):
		if _, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err != nil {
			return fail("not a ZIP of tables: %v", err)
		}
	default:
		return fail("unknown kind")
	}
	return nil
}

func format(b []byte) string {
	var d struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(b, &d) != nil {
		return ""
	}
	return d.Format
}

// API takes the risk export and the reports through the gateway as a
// service account (OAuth client credentials, F-001 T-33): it sees what
// that account sees, under row-level security like any caller. The
// account needs scenario.view, library.view and control.view and
// report.export (by approval) at the root business unit.
type API struct {
	Base     string // https://<platform host>
	HTTP     *http.Client
	ClientID string
	Secret   string // never logged
	Reason   string
	Poll     time.Duration // default 2 s
	Timeout  time.Duration // a report's generation; default 30 min

	token   string
	expires time.Time
}

func (a *API) client() *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return http.DefaultClient
}

// authorize gets an access token (client credentials).
func (a *API) authorize(ctx context.Context) error {
	if a.token != "" && time.Until(a.expires) > time.Minute {
		return nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {a.ClientID}, "client_secret": {a.Secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Base+"/api/v1/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.client().Do(req)
	if err != nil {
		return fmt.Errorf("decommission: the token endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&t)
	if resp.StatusCode != http.StatusOK || t.AccessToken == "" {
		return fmt.Errorf("decommission: the service account was refused a token (%d %s)", resp.StatusCode, t.Error)
	}
	a.token, a.expires = t.AccessToken, time.Now().Add(time.Duration(t.ExpiresIn)*time.Second)
	return nil
}

func (a *API) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	if err := a.authorize(ctx); err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("X-Fair-Reason", url.PathEscape(a.Reason))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		var k [16]byte
		_, _ = rand.Read(k[:])
		req.Header.Set("Idempotency-Key", "decommission-"+hex.EncodeToString(k[:]))
	}
	return a.client().Do(req)
}

func apiError(what string, resp *http.Response) error {
	var e struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
	return fmt.Errorf("%s: %d %s %s", what, resp.StatusCode, e.Error, e.Detail)
}

// download copies a file response to w and checks it against its
// X-Fair-Digest (sha256=<hex>) and want, when given.
func download(resp *http.Response, w io.Writer, want string) error {
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), resp.Body); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if hdr := strings.TrimPrefix(resp.Header.Get("X-Fair-Digest"), "sha256="); hdr != got {
		return fmt.Errorf("the file's digest %s is not the one the platform gave (%s)", got, hdr)
	}
	if want != "" && want != got {
		return fmt.Errorf("the file's digest %s is not the one recorded (%s)", got, want)
	}
	return nil
}

// RiskExport writes the export of everything under bu, archived items
// included.
func (a *API) RiskExport(ctx context.Context, bu string, w io.Writer) error {
	resp, err := a.do(ctx, http.MethodGet, "/api/v1/risk/export?archived=true&bu="+url.QueryEscape(bu), nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return apiError("the risk export", resp)
	}
	return download(resp, w, "")
}

type report struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Failure string `json:"failure"`
	Files   []struct {
		Format string `json:"format"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// Report requests a report of kind over bu as JSON and CSV and waits until
// it is generated.
func (a *API) Report(ctx context.Context, kind, bu string) (string, error) {
	resp, err := a.do(ctx, http.MethodPost, "/api/v1/reports", map[string]any{"kind": kind, "bu_id": bu, "formats": []string{"json", "csv"},
		"reason": a.Reason})
	if err != nil {
		return "", err
	}
	var r report
	if resp.StatusCode != http.StatusAccepted {
		defer func() { _ = resp.Body.Close() }()
		return "", apiError("the report request", resp)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
	_ = resp.Body.Close()
	if err != nil {
		return "", err
	}
	poll, timeout := a.Poll, a.Timeout
	if poll <= 0 {
		poll = 2 * time.Second
	}
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	end := time.Now().Add(timeout)
	for r.State != "succeeded" {
		if r.State == "failed" {
			return r.ID, fmt.Errorf("the %s report failed: %s", kind, r.Failure)
		}
		if time.Now().After(end) {
			return r.ID, fmt.Errorf("the %s report is still %s", kind, r.State)
		}
		select {
		case <-ctx.Done():
			return r.ID, ctx.Err()
		case <-time.After(poll):
		}
		if r, err = a.get(ctx, r.ID); err != nil {
			return r.ID, err
		}
	}
	return r.ID, nil
}

func (a *API) get(ctx context.Context, id string) (report, error) {
	var r report
	resp, err := a.do(ctx, http.MethodGet, "/api/v1/reports/"+url.PathEscape(id), nil)
	if err != nil {
		return r, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return r, apiError("the report", resp)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
	return r, err
}

// ReportFile writes a generated report's file, checked against the
// digest the report records.
func (a *API) ReportFile(ctx context.Context, id, format string, w io.Writer) error {
	r, err := a.get(ctx, id)
	if err != nil {
		return err
	}
	want := ""
	for _, f := range r.Files {
		if f.Format == format {
			want = f.SHA256
		}
	}
	if want == "" {
		return fmt.Errorf("the report has no %s file", format)
	}
	resp, err := a.do(ctx, http.MethodGet, "/api/v1/reports/"+url.PathEscape(id)+"/files/"+format, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return apiError("the report file", resp)
	}
	return download(resp, w, want)
}
