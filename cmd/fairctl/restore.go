package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/pgbackup"
	"github.com/rformer/fair-app/internal/preflight"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
	"github.com/rformer/fair-app/internal/restorerun"
)

// F-014 T-26 (AC-37, AC-38, AC-40; design §3.11, §6.2): `fairctl restore`
// restores the same installation on a new cluster from a key snapshot and
// a data set (both verified first, against the backup signing key the
// administrator holds), and `fairctl restore verify` verifies it again.
// The installation stays closed (install.state() 'restoring': every
// service answers 503) until a verification passes: amcheck, the row
// counts at T, posture.mac_mismatches(), the audit trail's full
// verification, every referenced object's digest.
//
// In this build: a new cluster only (-new-cluster), to the set's T only,
// the data set from a directory (`fairctl backup run -to DIR`, which embeds
// the bundled database's backups), not with the bundled OpenBao (its raft
// snapshot is not taken). A brought PostgreSQL is restored by the
// customer to T before this command runs.

// restoreIDOf is a restore's identifier: the same set gives the same
// restore, so a run that stopped resumes it (install.begin_restore).
func restoreIDOf(setID, digest string) string {
	h := sha256.Sum256([]byte("fair restore\x00" + setID + "\x00" + digest))
	h[6] = h[6]&0x0f | 0x80 // version 8
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// restoreEnv opens the cluster for a restore (tests replace it).
var restoreEnv = func(d *installer.Decisions, kf kubeFlags) (*installProvisioning, error) {
	h := provisionpkg.NewHelm(kf.kubeconfig, kf.context)
	cfg, err := h.Getter.ToRESTConfig()
	if err != nil {
		return nil, fmt.Errorf("the cluster is unreachable: %w", err)
	}
	k, err := provisionpkg.NewKube(cfg)
	if err != nil {
		return nil, err
	}
	return &installProvisioning{d: d, kf: kf, kube: k, helm: h}, nil
}

type restoreFlags struct {
	keys, keySet, escrow, signing, from, targetTime *string
	newCluster                                      *bool
}

func restoreCmd(e *env, args []string) int {
	const name = "restore"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	clusterFlags(fs)
	decisionsFlag(fs)
	pkgFlag(fs)
	keyFile := fs.String("key", "", "the pinned release public key")
	backupID := fs.String("backup", "", "the data set to restore")
	f := restoreFlags{
		keys:       fs.String("keys", "", "the directory holding the key snapshot"),
		keySet:     fs.String("key-set", "", "the key snapshot's set"),
		escrow:     fs.String("escrow-key", "", "the key-escrow key file"),
		signing:    fs.String("signing-key", "", "the backup signing public key (PEM; the install report's backup_signing_public_key)"),
		from:       fs.String("from", "", "the directory holding the data set (fairctl backup run -to)"),
		targetTime: fs.String("target-time", "", "restore to this time (RFC 3339; in this build only the set's T)"),
		newCluster: fs.Bool("new-cluster", false, "restore into a new cluster (required in this build)"),
	}
	rawOverrides := &multi{}
	fs.Var(rawOverrides, "override", "the new cluster's chart preflight: proceed past a failed check, CHECK:SUBJECT=REASON (repeatable; never the hard floor)")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	usage := "usage: fairctl restore " + argsOf(name)
	for _, fl := range []struct{ name, v string }{{"decisions", fs.Lookup("decisions").Value.String()}, {"package", fs.Lookup("package").Value.String()},
		{"key", *keyFile}, {"backup", *backupID}, {"from", *f.from}, {"keys", *f.keys}, {"key-set", *f.keySet}, {"escrow-key", *f.escrow},
		{"signing-key", *f.signing}} {
		if fl.v == "" {
			return out.Fail(name, exitUsage, installer.CodeUsage, "-"+fl.name+" is required\n"+usage)
		}
	}
	if fs.NArg() != 0 {
		return out.Fail(name, exitUsage, installer.CodeUsage, usage)
	}
	if !*f.newCluster {
		return out.Fail(name, exitUsage, installer.CodeNotAvailable, "a restore in place is not yet available in this build; restore into a new cluster (-new-cluster)")
	}
	d, code, ok := loadDecisions(out, name, fs.Lookup("decisions").Value.String())
	if !ok {
		return code
	}
	var overrides []preflight.Override
	for _, o := range d.Overrides {
		overrides = append(overrides, preflight.Override{Check: o.Check, Subject: o.Subject, Reason: o.Reason})
	}
	for _, raw := range *rawOverrides {
		o, err := parseOverride(raw)
		if err != nil {
			return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
		}
		overrides = append(overrides, preflight.Override{Check: o.Check, Subject: o.Subject, Reason: o.Reason})
	}
	if d.Dependencies.OpenBao.Bundled {
		return out.Fail(name, exitRefused, installer.CodeNotAvailable, "a restore with the bundled OpenBao is not yet available in this build (its raft snapshot is not taken)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail := func(err error) int { return report(out, name, err) }

	// The release package, then both sets, before anything changes.
	if _, err := verifyPackage(fs.Lookup("package").Value.String(), *keyFile); err != nil {
		return fail(err)
	}
	// The installation is the licence's (verified offline, as install does).
	lv, err := licenseVerifier()
	if err != nil {
		return fail(err)
	}
	lic, err := installrun.FileLicense{Path: d.Path(d.LicenseFile), Mode: d.Mode, Verifier: lv}.License(ctx)
	if err != nil {
		return fail(fmt.Errorf("the licence: %w", err))
	}
	src, escrowFile, err := restoreSources(lic.InstallationID, f, *backupID)
	if err != nil {
		return fail(err)
	}
	opened, err := restorerun.Open(ctx, src)
	if err != nil {
		return fail(err)
	}
	if *f.targetTime != "" {
		t, err := time.Parse(time.RFC3339Nano, *f.targetTime)
		if err != nil {
			return out.Fail(name, exitUsage, installer.CodeUsage, "-target-time: "+err.Error())
		}
		if !t.Equal(opened.PointInTime) {
			return out.Fail(name, exitUsage, installer.CodeNotAvailable, fmt.Sprintf("restoring to another time than the set's T (%s) is not yet available in this build",
				opened.PointInTime.Format(time.RFC3339Nano)))
		}
	}
	bundledPG := d.Dependencies.Postgres.Bundled
	if bundledPG && !opened.Embedded {
		return fail(errors.New("the set does not embed the bundled database's backups; take it with fairctl backup run -to DIR"))
	}
	restoreID := restoreIDOf(src.DataSetID, opened.Data.Digest())
	out.Fact("restore", restoreID)
	out.Fact("set", src.DataSetID+" (T "+opened.PointInTime.Format(time.RFC3339)+")")
	out.Fact("key snapshot", src.KeySetID)

	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String(),
		pkg: fs.Lookup("package").Value.String(), key: *keyFile}
	p, err := restoreEnv(d, kf)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	pe, err := p.env(nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = pe.Close(context.WithoutCancel(ctx)) }()
	pe.Out = out
	escrowLocs, err := provisionpkg.EscrowLocations(d)
	if err != nil {
		return fail(err)
	}
	var staged *restorerun.Staged
	pe.Restore = &provisionpkg.Restore{
		Secrets: func(ctx context.Context, st credentials.Stores, store string) error {
			c, k, err := opened.WriteSecrets(ctx, st, store, escrowLocs, escrowFile)
			if err == nil && c+k > 0 {
				out.Fact("keys ("+store+")", fmt.Sprintf("%d restored, %d already there", c, k))
			}
			return err
		},
	}
	if bundledPG {
		pe.Restore.Postgres = func(ctx context.Context, bucket backup.Destination, cluster map[string]any) (map[string]any, error) {
			bk, signer, _, err := pe.BackupKeys(ctx, false)
			if err != nil {
				return nil, err
			}
			if string(bk) != string(opened.BackupKey) {
				return nil, errors.New("the key store's backup key is not the snapshot's")
			}
			staged, err = opened.StagePostgres(ctx, nil, bucket, &pgbackup.Keys{Backup: bk, Signing: signer}, src.InstallationID, restoreID, version, time.Now())
			if err != nil {
				return nil, err
			}
			out.Fact("database", fmt.Sprintf("base backup and %d WAL files staged; recovery to %s (exclusive)", staged.WAL, staged.TargetLSN))
			c, err := copyObject(cluster)
			if err != nil {
				return nil, err
			}
			return c, restorerun.RecoveryCluster(c, staged)
		}
	}

	// Keys, then the database recovered to T.
	if _, err := pe.Credentials(ctx); err != nil {
		return fail(err)
	}
	admin, _, closeAdmin, err := pe.AdminConn(ctx)
	if err != nil {
		return fail(err)
	}
	defer closeAdmin()
	aq, ok := admin.(*pgx.Conn)
	if !ok {
		return fail(errors.New("the database administrator's connection"))
	}
	var first []restorerun.Check
	if bundledPG && opened.Index != nil {
		// Before anything writes: the counts compare only now.
		first = append(first, restorerun.CheckRowCounts(ctx, aq, opened.Index.RowCounts))
	}
	if err := pe.Database(ctx); err != nil {
		return fail(err)
	}
	conn, err := pe.MigratorConn(ctx)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	targetLSN := ""
	if staged != nil {
		targetLSN = staged.TargetLSN
	}
	st, err := opened.Begin(ctx, conn, restoreID, src.KeySetID, targetLSN, true, version, operatorActor(d))
	if err != nil {
		return fail(err)
	}
	out.Fact("installation", "closed while restoring ("+st+")")
	if st == "resumed" {
		// The counts compare only before anything wrote: a resumed restore
		// keeps the first comparison it recorded.
		first = nil
		if c, ok, err := restorerun.FirstRowCounts(ctx, conn, restoreID); err != nil {
			return fail(err)
		} else if ok {
			first = append(first, c)
		} else if bundledPG {
			first = append(first, restorerun.Check{Name: "row_counts", Detail: "the restore resumed before its row counts were recorded; restore again into a new cluster"})
		}
	}

	// Buckets and streams, then the stores' objects with their retention
	// and holds, and the database's references to the new versions.
	if err := pe.Provision(ctx); err != nil {
		return fail(err)
	}
	_, stores, err := pe.BackupStores(ctx)
	if err != nil {
		return fail(err)
	}
	readers := map[string]restorerun.ObjectReader{}
	var worm *objstore.Store
	for _, s := range stores {
		ost, ok := s.Store.(*objstore.Store)
		if !ok {
			return fail(fmt.Errorf("the store %s", s.Name))
		}
		readers[s.Name] = ost
		if s.Name == "audit-worm" {
			worm = ost
		}
		if !slicesContains(opened.Components(), "objects/"+s.Name) {
			continue
		}
		r, err := opened.PutObjects(ctx, s.Name, ost, time.Now())
		if err != nil {
			return fail(err)
		}
		if _, err := restorerun.MapVersions(ctx, conn, restoreID, operatorActor(d), r); err != nil {
			return fail(err)
		}
		out.Fact("objects "+s.Name, fmt.Sprintf("%d put, %d kept, %d legal holds", r.Put, r.Kept, r.Holds))
	}

	// The audit trail's lost checkpoints (copies past T in a write-once
	// store that survived) are declared before any service runs.
	pool, err := poolOf(ctx, conn)
	if err != nil {
		return fail(err)
	}
	defer pool.Close()
	if worm != nil {
		if err := declareGap(ctx, pool, worm, restoreID, operatorActor(d), out); err != nil {
			return fail(err)
		}
	}

	// The new cluster carries the decisions' attestations as an install's
	// does, and the chart's in-cluster preflight takes the overrides.
	if d.NodeFIPS.Evidence == "attest" {
		if err := p.kube.AttestNodeFIPS(ctx, d.NodeFIPS.Reason); err != nil {
			return fail(err)
		}
	}
	for _, c := range d.Attestations.StorageEncryption {
		if err := p.kube.AttestStorageClass(ctx, c.Class, c.Reason); err != nil {
			return fail(err)
		}
	}
	pe.HookDecisions = preflight.InstallDecisionsOf(d, overrides)
	if err := pe.Chart(ctx); err != nil {
		return fail(err)
	}
	// The verification, with the services running and the installation
	// closed until it passed.
	rep := restoreVerification(ctx, p.kube, conn, aq, restoreID, first, readers)
	state, err := restorerun.Record(ctx, conn, rep, operatorActor(d))
	if err != nil {
		return fail(err)
	}
	return printVerification(out, name, rep, state)
}

func slicesContains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// restoreSources reads the restore's inputs: the trusted signing key, the
// escrow key file, the directories.
func restoreSources(installationID string, f restoreFlags, dataSet string) (restorerun.Sources, []byte, error) {
	var s restorerun.Sources
	pub, err := os.ReadFile(*f.signing) // #nosec G304 -- the administrator's trusted key
	if err != nil {
		return s, nil, fmt.Errorf("-signing-key: %w", err)
	}
	if s.SigningKey, err = backup.ParsePublicKey(pub); err != nil {
		return s, nil, fmt.Errorf("-signing-key: %w", err)
	}
	escrowFile, err := os.ReadFile(*f.escrow) // #nosec G304 -- the administrator's key-escrow key
	if err != nil {
		return s, nil, fmt.Errorf("-escrow-key: %w", err)
	}
	if s.EscrowKey, err = backup.ParseKey(escrowFile); err != nil {
		return s, nil, fmt.Errorf("-escrow-key: %w", err)
	}
	if s.Keys, err = backup.NewDirectory(*f.keys); err != nil {
		return s, nil, fmt.Errorf("-keys: %w", err)
	}
	if s.Data, err = backup.NewDirectory(*f.from); err != nil {
		return s, nil, fmt.Errorf("-from: %w", err)
	}
	s.KeySetID, s.DataSetID, s.InstallationID, s.Release = *f.keySet, dataSet, installationID, version
	return s, escrowFile, nil
}

// copyObject deep-copies a rendered object.
func copyObject(o map[string]any) (map[string]any, error) {
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	var c map[string]any
	return c, json.Unmarshal(b, &c)
}

// poolOf opens a small pool with a connection's configuration (the
// forward it uses stays open for the process).
func poolOf(ctx context.Context, c *pgx.Conn) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pc.ConnConfig = c.Config().Copy()
	pc.MaxConns, pc.MinConns = 2, 2
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	// A port forward drops a new connection now and then (the handshake
	// sees EOF): open both connections first, retrying, so the work
	// itself runs on connections that are up.
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		if last = warm(ctx, pool, int(pc.MaxConns)); last == nil {
			return pool, nil
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	pool.Close()
	return nil, last
}

// warm acquires n connections at once, then releases them to the pool.
func warm(ctx context.Context, pool *pgxpool.Pool, n int) error {
	var held []*pgxpool.Conn
	defer func() {
		for _, c := range held {
			c.Release()
		}
	}()
	for range n {
		c, err := pool.Acquire(ctx)
		if err != nil {
			return err
		}
		held = append(held, c)
	}
	return nil
}

// declareGap declares the checkpoints the restore lost (F-014 T-27):
// write-once copies past the restored head. Nothing lost declares nothing.
func declareGap(ctx context.Context, pool *pgxpool.Pool, worm *objstore.Store, restoreID, operator string, out *installer.Output) error {
	head, ok, err := auditsvc.ReadRestoreHead(ctx, pool)
	if err != nil || !ok {
		return err
	}
	copies, err := auditsvc.LostCopies(ctx, worm, head.Instance, head.RestoredSegment)
	if err != nil {
		return err
	}
	if len(copies) == 0 {
		out.Fact("audit trail", "no checkpoint was lost")
		return nil
	}
	keys, err := auditsvc.PlatformKeys(ctx, pool)
	if err != nil {
		return err
	}
	g, err := auditsvc.RestoreGap{DB: pool, Keys: keys}.Declare(ctx, restoreID, operator, copies)
	if err != nil && !errors.Is(err, auditsvc.ErrNothingLost) {
		return err
	}
	if err == nil {
		out.Fact("audit trail", fmt.Sprintf("restore gap declared: segments %d to %d lost", g.LostSegmentFrom, g.LostSegmentTo))
	}
	return nil
}

// restoreVerification runs the checks (design §3.11): the first ones
// (row counts, taken before anything wrote), amcheck, the row MACs, every
// referenced object, and the audit trail's full verification: `audit
// verify -once -full` in a running audit pod, with the service's own
// credentials and stores (the chart is installed by then; the
// installation stays closed until every check passed).
func restoreVerification(ctx context.Context, pods auditPods, conn *pgx.Conn, admin *pgx.Conn, restoreID string, first []restorerun.Check,
	readers map[string]restorerun.ObjectReader) *restorerun.Report {
	checks := append([]restorerun.Check{}, first...)
	checks = append(checks, restorerun.Amcheck(ctx, admin), restorerun.CheckMACs(ctx, conn), restorerun.CheckObjects(ctx, conn, readers))
	checks = append(checks, auditInPod(ctx, pods))
	return restorerun.NewReport(restoreID, time.Now(), checks...)
}

// auditPods finds the audit service's pods and runs a command in one.
type auditPods interface {
	Pods(ctx context.Context, namespace, selector string) ([]string, error)
	Exec(ctx context.Context, namespace, pod, container string, command []string, limit int) ([]byte, int, error)
}

// auditVerifyOutput is `audit verify -once -full`'s line (cmd/audit).
type auditVerifyOutput struct {
	OK       bool   `json:"ok"`
	Finished bool   `json:"finished"`
	Reason   string `json:"reason"`
}

// auditWait bounds the wait for a running audit pod.
var auditWait = 5 * time.Minute

func auditInPod(ctx context.Context, pods auditPods) restorerun.Check {
	deadline := time.Now().Add(auditWait)
	var pod string
	for {
		names, err := pods.Pods(ctx, credentials.NSPlatform, "app.kubernetes.io/name=audit")
		if err == nil && len(names) > 0 {
			pod = names[0]
			break
		}
		if time.Now().After(deadline) {
			if err == nil {
				err = errors.New("no audit pod is running")
			}
			return restorerun.AuditCheck(false, "", err)
		}
		select {
		case <-ctx.Done():
			return restorerun.AuditCheck(false, "", ctx.Err())
		case <-time.After(3 * time.Second):
		}
	}
	b, _, err := pods.Exec(ctx, credentials.NSPlatform, pod, "audit", []string{"/audit", "verify", "-once", "-full"}, 1<<16)
	if err != nil {
		return restorerun.AuditCheck(false, "", err)
	}
	// The result is the last line; the service's audit sink may write
	// the run's events as JSON lines before it.
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	var o auditVerifyOutput
	if err := json.Unmarshal(bytes.TrimSpace(lines[len(lines)-1]), &o); err != nil {
		return restorerun.AuditCheck(false, "", fmt.Errorf("audit verify in %s: unreadable output", pod))
	}
	if !o.Finished && !o.OK {
		return restorerun.AuditCheck(false, "", fmt.Errorf("audit verify in %s: %s", pod, o.Reason))
	}
	return restorerun.AuditCheck(o.OK, o.Reason, nil)
}

func printVerification(out *installer.Output, name string, rep *restorerun.Report, state string) int {
	if out.JSON {
		_ = out.Document(struct {
			Command string `json:"command"`
			OK      bool   `json:"ok"`
			State   string `json:"state"`
			*restorerun.Report
		}{name, rep.OK, state, rep})
	} else {
		for _, c := range rep.Checks {
			mark := "passed"
			if !c.OK {
				mark = "FAILED"
			}
			out.Line("%-10s %s: %s", c.Name, mark, c.Detail)
			for _, f := range c.Failures {
				out.Line("           %s", f)
			}
		}
		out.Fact("installation", state)
	}
	if !rep.OK {
		return exitRefused
	}
	return exitOK
}

func restoreVerifyCmd(e *env, args []string) int {
	const name = "restore verify"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := outputFlags(fs)
	clusterFlags(fs)
	decisionsFlag(fs)
	pkgFlag(fs)
	keyFile := fs.String("key", "", "the pinned release public key")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return code
	}
	usage := "usage: fairctl restore verify " + argsOf(name)
	if fs.NArg() != 0 || fs.Lookup("decisions").Value.String() == "" || fs.Lookup("package").Value.String() == "" || *keyFile == "" {
		return out.Fail(name, exitUsage, installer.CodeUsage, "-decisions, -package and -key are required\n"+usage)
	}
	d, code, ok := loadDecisions(out, name, fs.Lookup("decisions").Value.String())
	if !ok {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail := func(err error) int { return report(out, name, err) }
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String(),
		pkg: fs.Lookup("package").Value.String(), key: *keyFile}
	p, err := restoreEnv(d, kf)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error())
	}
	pe, err := p.env(nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = pe.Close(context.WithoutCancel(ctx)) }()
	conn, err := pe.MigratorConn(ctx)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	var restoreID string
	if err := conn.QueryRow(ctx, "SELECT restore_id::text FROM install.restores(1)").Scan(&restoreID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fail(errors.New("no restore is recorded"))
		}
		return fail(err)
	}
	if _, err := conn.Exec(ctx, "SELECT install.reverify_restore($1, $2)", restoreID, operatorActor(d)); err != nil {
		return fail(err)
	}
	var first []restorerun.Check
	if c, ok, err := restorerun.FirstRowCounts(ctx, conn, restoreID); err != nil {
		return fail(err)
	} else if ok {
		c.Detail = strings.TrimSpace(c.Detail + " (compared when the database was recovered)")
		first = append(first, c)
	}
	admin, _, closeAdmin, err := pe.AdminConn(ctx)
	if err != nil {
		return fail(err)
	}
	defer closeAdmin()
	aq, ok := admin.(*pgx.Conn)
	if !ok {
		return fail(errors.New("the database administrator's connection"))
	}
	_, stores, err := pe.BackupStores(ctx)
	if err != nil {
		return fail(err)
	}
	readers := map[string]restorerun.ObjectReader{}
	for _, s := range stores {
		if r, ok := s.Store.(restorerun.ObjectReader); ok {
			readers[s.Name] = r
		}
	}
	out.Fact("restore", restoreID)
	rep := restoreVerification(ctx, p.kube, conn, aq, restoreID, first, readers)
	state, err := restorerun.Record(ctx, conn, rep, operatorActor(d))
	if err != nil {
		return fail(err)
	}
	return printVerification(out, name, rep, state)
}
