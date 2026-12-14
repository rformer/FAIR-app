package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/audit/evidence"
	"github.com/rformer/fair-app/internal/decommission"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/objstore"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
	events "github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/settings"
)

// F-014 T-30 (AC-47 to AC-50; design §3.14): `fairctl uninstall` and
// `fairctl decommission export | destroy | record`. Like the backup
// commands they reach the installation from the administrator's machine
// through the decisions file.

// releaseUninstaller is the Helm release's (tests replace it).
var releaseUninstaller = func(kf kubeFlags) provisionpkg.ReleaseUninstaller {
	return provisionpkg.NewHelm(kf.kubeconfig, kf.context)
}

func kubeFlagsOf(fs *flag.FlagSet) kubeFlags {
	return kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String()}
}

func uninstallCmd(e *env, args []string) int {
	const name = "uninstall"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	kept, err := provisionpkg.KeptOnUninstall(b.d)
	if err != nil {
		return b.fail(err)
	}
	// The trail first: an uninstall that cannot be recorded does not run.
	conn, err := b.env.MigratorConn(b.ctx)
	if err != nil {
		return b.out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
	}
	kj, _ := json.Marshal(kept)
	var state string
	err = conn.QueryRow(b.ctx, "SELECT install.record_uninstall($1::jsonb, $2)", string(kj), b.d.Operator).Scan(&state)
	_ = conn.Close(context.WithoutCancel(b.ctx))
	if err != nil {
		return b.fail(fmt.Errorf("recording the uninstall: %w", err))
	}
	info, err := b.env.Uninstall(b.ctx, releaseUninstaller(kubeFlagsOf(fs)))
	if err != nil {
		return b.fail(err)
	}
	if b.out.JSON {
		_ = b.out.Document(struct {
			Command string                       `json:"command"`
			OK      bool                         `json:"ok"`
			State   string                       `json:"state"`
			Kept    []provisionpkg.Kept          `json:"kept"`
			Removed []provisionpkg.ClusterObject `json:"removed"`
		}{name, true, state, kept, provisionpkg.FairctlObjects})
		return exitOK
	}
	b.out.Line("removed the Helm release %s and fairctl's cluster objects", provisionpkg.ReleaseName)
	if strings.TrimSpace(info) != "" {
		b.out.Line("helm: %s", strings.TrimSpace(info))
	}
	b.out.Line("kept:")
	for _, k := range kept {
		line := "  " + k.What + ": " + k.Where
		if k.Note != "" {
			line += " (" + k.Note + ")"
		}
		b.out.Line("%s", line)
	}
	b.out.Line("the installation's record stays %s; to destroy the data, run fairctl decommission export, then destroy", state)
	return exitOK
}

// migratorRecords are decommission.Records as app_migrator.
type migratorRecords struct{ conn *pgx.Conn }

func (r migratorRecords) Status(ctx context.Context) (decommission.Status, error) {
	var b []byte
	if err := r.conn.QueryRow(ctx, "SELECT install.decommission_status()").Scan(&b); err != nil {
		return decommission.Status{}, err
	}
	return decommission.ParseStatus(b)
}

func (r migratorRecords) Start(ctx context.Context, reason, operator string) error {
	_, err := r.conn.Exec(ctx, "SELECT install.decommission_start($1, $2)", reason, operator)
	return err
}

func (r migratorRecords) Record(ctx context.Context, x decommission.Export, detail map[string]string, operator string) error {
	d, _ := json.Marshal(detail)
	_, err := r.conn.Exec(ctx, "SELECT install.record_final_export($1, $2, $3, $4, $5::jsonb, $6)", x.Kind, x.File, x.SHA256, x.Size, string(d), operator)
	return err
}

// trail is the audit side of decommissioning, as the audit service runs
// it: app_audit, the checkpoint key and the stores, read from the key
// store into memory.
type trail struct {
	env      *provisionpkg.Env
	audit    *pgxpool.Pool
	migrator *pgxpool.Pool
	key      *ecdsa.PrivateKey
	store    *objstore.Store
	worm     *objstore.Store
	reason   string
	sc       *settings.Client
}

func openTrail(ctx context.Context, env *provisionpkg.Env, reason string) (*trail, error) {
	t := &trail{env: env, reason: reason}
	var err error
	if t.audit, err = env.Pool(ctx, "app_audit"); err != nil {
		return nil, err
	}
	if t.migrator, err = env.Pool(ctx, "app_migrator"); err != nil {
		t.close()
		return nil, err
	}
	if t.key, err = env.CheckpointKey(ctx); err != nil {
		t.close()
		return nil, err
	}
	stores, _, err := env.OpenStores(ctx)
	if err != nil {
		t.close()
		return nil, err
	}
	t.store, t.worm = stores["audit-store"], stores["audit-worm"]
	if t.store == nil {
		t.close()
		return nil, errors.New("the audit store is not configured")
	}
	t.sc = settings.NewClient(settings.ClientOptions{Source: settings.DBSource{DB: t.audit}, Service: "fairctl"})
	if err := t.sc.Register(settings.F002Defs()...); err != nil {
		t.close()
		return nil, err
	}
	if err := t.sc.Refresh(ctx); err != nil {
		t.close()
		return nil, fmt.Errorf("the audit settings: %w", err)
	}
	return t, nil
}

func (t *trail) close() {
	if t.audit != nil {
		t.audit.Close()
	}
	if t.migrator != nil {
		t.migrator.Close()
	}
}

func (t *trail) retention() (online, total time.Duration) {
	online, err := t.sc.Duration(settings.KeyAuditRetentionOnline, "")
	if err != nil {
		online = 365 * 24 * time.Hour
	}
	total, err = t.sc.Duration(settings.KeyAuditRetentionTotal, "")
	if err != nil {
		total = 2557 * 24 * time.Hour
	}
	return online, total
}

func (t *trail) checkpointer(emit events.Emitter) *auditsvc.Checkpointer {
	return &auditsvc.Checkpointer{DB: t.audit, Key: t.key, Audit: emit, WORM: t.worm, Retain: func() time.Duration {
		_, total := t.retention()
		return total
	}}
}

// emitter records into the trail as app_audit.
func (t *trail) emitter() events.Emitter {
	return events.WithTrail(events.NewMemory(), events.Trail{DB: t.audit})
}

// Export implements decommission.AuditExporter: the whole trail's evidence
// export, made by the audit service's exporter.
func (t *trail) Export(ctx context.Context, w io.Writer) (string, error) {
	id, err := auditsvc.FinalExportRequest(ctx, t.audit, t.reason)
	if err != nil {
		return "", err
	}
	emit := t.emitter()
	x := auditsvc.Exporter{DB: t.audit, Checkpointer: t.checkpointer(emit), Store: t.store, Archives: t.store, Audit: emit}
	res, err := x.Run(ctx, id)
	if err != nil {
		return id, err
	}
	rc, err := t.store.Open(ctx, res.Object)
	if err != nil {
		return id, err
	}
	defer func() { _ = rc.Close() }()
	_, err = io.Copy(w, rc)
	return id, err
}

// Keys implements decommission.AuditExporter.
func (t *trail) Keys(ctx context.Context) (evidence.Keys, error) {
	return auditsvc.PlatformKeys(ctx, t.migrator)
}

// apiClient is the platform API over TLS 1.2 or later, verified against
// the CA file when given (else the system's roots).
func apiClient(caFile string) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, err := os.ReadFile(caFile) // #nosec G304 -- the administrator's file
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s holds no certificate", caFile)
		}
		cfg.RootCAs = pool
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func decommissionExportCmd(e *env, args []string) int {
	const name = "decommission export"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dir := fs.String("dir", "", "the decommissioning directory (created 0700): the final exports go there")
	api := fs.String("api", "", "the platform's address, https://HOST")
	ca := fs.String("api-ca", "", "the CA file that verifies the platform's address (default: the system's roots)")
	clientID := fs.String("client-id", "", "the service account's client id (report.export and the risk view permissions at the root)")
	secretFile := fs.String("client-secret-file", "", "the file holding the service account's client secret")
	reason := fs.String("reason", "", "why the installation is decommissioned (recorded)")
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	if *dir == "" || *api == "" || *clientID == "" || *secretFile == "" || strings.TrimSpace(*reason) == "" {
		return b.out.Fail(name, exitUsage, installer.CodeUsage, "usage: fairctl "+name+" "+argsOf(name))
	}
	if !strings.HasPrefix(*api, "https://") {
		return b.out.Fail(name, exitUsage, installer.CodeUsage, "-api must be an https:// address")
	}
	secret, err := os.ReadFile(*secretFile) // #nosec G304 -- the administrator's file
	if err != nil {
		return b.fail(err)
	}
	hc, err := apiClient(*ca)
	if err != nil {
		return b.fail(err)
	}
	conn, err := b.env.MigratorConn(b.ctx)
	if err != nil {
		return b.out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
	}
	defer func() { _ = conn.Close(context.WithoutCancel(b.ctx)) }()
	tr, err := openTrail(b.ctx, b.env, *reason)
	if err != nil {
		return b.out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	defer tr.close()
	xs, err := decommission.TakeExports(b.ctx, decommission.ExportEnv{Dir: *dir, Operator: b.d.Operator, Reason: *reason,
		Records: migratorRecords{conn},
		API:     &decommission.API{Base: strings.TrimRight(*api, "/"), HTTP: hc, ClientID: *clientID, Secret: strings.TrimSpace(string(secret)), Reason: *reason},
		Audit:   tr, Log: func(f string, a ...any) { b.out.Line(f, a...) }})
	if err != nil {
		return b.fail(err)
	}
	if b.out.JSON {
		_ = b.out.Document(struct {
			Command string                `json:"command"`
			OK      bool                  `json:"ok"`
			Dir     string                `json:"dir"`
			Exports []decommission.Export `json:"exports"`
		}{name, true, *dir, xs})
		return exitOK
	}
	b.out.Line("the final exports are in %s and verified; keep them with the decommissioning record", *dir)
	return exitOK
}

// platform is decommission.Platform over the installation.
type platform struct {
	env       *provisionpkg.Env
	conn      *pgx.Conn
	tr        *trail
	uninstall provisionpkg.ReleaseUninstaller
}

func (p *platform) Status(ctx context.Context) (decommission.Status, error) {
	return migratorRecords{p.conn}.Status(ctx)
}

func (p *platform) AuditState(ctx context.Context) (auditsvc.FinalState, error) {
	return auditsvc.ReadFinalState(ctx, p.tr.audit)
}

func (p *platform) StopWriters(ctx context.Context) error { return p.env.StopWriters(ctx) }

func (p *platform) FinalRun(ctx context.Context) (auditsvc.FinalResult, error) {
	emit := events.NewMemory()
	return auditsvc.FinalRun{
		Sequencer:    auditsvc.Sequencer{DB: p.tr.audit},
		Checkpointer: *p.tr.checkpointer(emit),
		Archiver:     auditsvc.Archiver{DB: p.tr.audit, Store: p.tr.store, Audit: emit, Retention: p.tr.retention},
		Verifier:     auditsvc.Verifier{DB: p.tr.audit, Audit: emit, WORM: p.tr.worm, Archive: p.tr.store},
	}.Run(ctx)
}

func (p *platform) CheckpointKeys(ctx context.Context) (evidence.Keys, error) { return p.tr.Keys(ctx) }

func (p *platform) BackupKeys(ctx context.Context) ([]decommission.Key, error) {
	pub, err := p.env.BackupSigningPublic(ctx)
	if err != nil {
		return nil, err
	}
	id, err := decommission.KeyID(pub)
	if err != nil {
		return nil, err
	}
	pemText, err := decommission.PublicPEM(pub)
	if err != nil {
		return nil, err
	}
	return []decommission.Key{{Purpose: decommission.KeyBackupSigning, KeyID: id, PublicKey: pemText}}, nil
}

func (p *platform) ExportKey(ctx context.Context) (*ecdsa.PrivateKey, error) {
	k, _, err := p.env.ExportKey(ctx)
	return k, err
}

func (p *platform) DropDatabase(ctx context.Context) (decommission.Item, error) {
	p.tr.close()
	_ = p.conn.Close(context.WithoutCancel(ctx))
	where, err := p.env.DropDatabase(ctx)
	if err != nil {
		return decommission.Item{}, err
	}
	return decommission.Item{Kind: decommission.ItemDatabase, Name: "the platform's database", Location: where}, nil
}

func (p *platform) Stores(ctx context.Context) ([]decommission.Store, error) {
	stores, labels, err := p.env.OpenStores(ctx)
	if err != nil {
		return nil, err
	}
	var out []decommission.Store
	for _, n := range []string{"audit-store", "audit-worm", "report-store", "backup-store"} {
		if s := stores[n]; s != nil {
			out = append(out, decommission.Store{Name: n, Label: labels[n], Client: s})
		}
	}
	return out, nil
}

func (p *platform) Keys(context.Context) ([]decommission.KeyEntry, error) {
	ls, err := p.env.KeyLocations()
	if err != nil {
		return nil, err
	}
	out := make([]decommission.KeyEntry, len(ls))
	for i, l := range ls {
		out[i] = decommission.KeyEntry{Name: l.Group, Location: l.Location.String(), Export: l.Group == "posture-export-key"}
	}
	return out, nil
}

func (p *platform) DestroyKey(ctx context.Context, k decommission.KeyEntry) error {
	ls, err := p.env.KeyLocations()
	if err != nil {
		return err
	}
	for _, l := range ls {
		if l.Location.String() == k.Location {
			return p.env.DestroyKey(ctx, l.Location)
		}
	}
	return fmt.Errorf("no key store entry %s", k.Location)
}

func (p *platform) Uninstall(ctx context.Context) error {
	_, err := p.env.Uninstall(ctx, p.uninstall)
	return err
}

func decommissionDestroyCmd(e *env, args []string) int {
	const name = "decommission destroy"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dir := fs.String("dir", "", "the decommissioning directory holding the final exports")
	inst := fs.String("installation", "", "the installation identifier")
	confirm := fs.String("confirm", "", "the installation identifier again")
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	if *dir == "" || *inst == "" || *confirm == "" {
		return b.out.Fail(name, exitUsage, installer.CodeUsage, "usage: fairctl "+name+" "+argsOf(name))
	}
	if *inst != *confirm {
		return b.fail(decommission.ErrConfirmation)
	}
	p := &platform{env: b.env, uninstall: releaseUninstaller(kubeFlagsOf(fs))}
	st, _ := os.Stat(filepath.Join(*dir, decommission.StateFile))
	resuming := st != nil
	if !resuming || !databaseGone(*dir) {
		conn, err := b.env.MigratorConn(b.ctx)
		if err != nil {
			return b.out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
		}
		p.conn = conn
		defer func() { _ = conn.Close(context.WithoutCancel(b.ctx)) }()
		if p.tr, err = openTrail(b.ctx, b.env, "decommissioning"); err != nil {
			return b.out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
		}
		defer p.tr.close()
	}
	f, err := decommission.Destroy(b.ctx, decommission.DestroyEnv{Dir: *dir, Installation: *inst, Confirm: *confirm, Operator: b.d.Operator,
		Release: version, Platform: p, Log: func(f string, a ...any) { b.out.Line(f, a...) }})
	if err != nil {
		return b.fail(err)
	}
	return printRecord(b.out, name, filepath.Join(*dir, decommission.RecordFile), f.Record)
}

// databaseGone reads the state file: a resumed destroy after the database
// step needs no database.
func databaseGone(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, decommission.StateFile)) // #nosec G304 -- the administrator's directory
	if err != nil {
		return false
	}
	var s struct {
		Done []string `json:"done"`
	}
	_ = json.Unmarshal(b, &s)
	for _, d := range s.Done {
		if d == "database" {
			return true
		}
	}
	return false
}

func printRecord(out *installer.Output, name, path string, r decommission.Record) int {
	if out.JSON {
		_ = out.Document(struct {
			Command string              `json:"command"`
			OK      bool                `json:"ok"`
			File    string              `json:"file"`
			Record  decommission.Record `json:"record"`
		}{name, true, path, r})
		return exitOK
	}
	out.Fact("installation", r.InstallationID)
	out.Fact("completed", r.CompletedAt.Format(time.RFC3339))
	out.Fact("record", path)
	out.Line("destroyed:")
	for _, it := range r.Destroyed {
		out.Line("  %s: %s (%s) at %s", it.Kind, it.Name, it.Location, it.At.Format(time.RFC3339))
	}
	out.Line("kept:")
	for _, it := range r.Kept {
		until := "under legal hold"
		if it.Until != nil {
			until = "until " + it.Until.Format(time.RFC3339)
		}
		out.Line("  %s: %s (%s) %s", it.Kind, it.Name, it.Location, until)
	}
	out.Line("final exports:")
	for _, x := range r.FinalExports {
		out.Line("  %s: %s sha256 %s", x.Kind, x.File, x.SHA256)
	}
	out.Line("public keys kept:")
	for _, k := range r.PublicKeys {
		out.Line("  %s: %s", k.Purpose, k.KeyID)
	}
	return exitOK
}

// decommissionRecordCmd verifies and prints the signed record destroy
// wrote (it needs no cluster: everything it verified is gone).
func decommissionRecordCmd(e *env, args []string) int {
	const name = "decommission record"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	dir := fs.String("dir", "", "the decommissioning directory")
	key := fs.String("key", "", "the export key's public key (PEM) to verify against (default: the record's own)")
	to := fs.String("out", "", "also write the verified record to this file")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	if *dir == "" || fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, "usage: fairctl "+name+" "+argsOf(name))
	}
	path := filepath.Join(*dir, decommission.RecordFile)
	raw, err := os.ReadFile(path) // #nosec G304 -- the administrator's directory
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, "no decommissioning record: run fairctl decommission destroy ("+err.Error()+")")
	}
	var pub *ecdsa.PublicKey
	if *key != "" {
		kb, err := os.ReadFile(*key) // #nosec G304 -- the administrator's file
		if err != nil {
			return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
		}
		if pub, err = decommission.ParsePublic(kb); err != nil {
			return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
		}
	}
	v, err := decommission.Verify(raw, pub)
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	if *to != "" {
		if err := os.WriteFile(*to, raw, 0o600); err != nil { // #nosec G703 -- the administrator names the file
			return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
		}
	}
	if !out.JSON {
		pinned := "against the export key the record lists (pass -key to pin it)"
		if v.Pinned {
			pinned = "against the given key"
		}
		out.Line("the decommissioning record verifies %s (key %s)", pinned, v.KeyID)
	}
	return printRecord(out, name, path, v.Record)
}
