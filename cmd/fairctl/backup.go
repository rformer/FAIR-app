package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/rest"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
)

// F-014 T-24 (AC-35, AC-36, AC-37; design §3.11, §6.2): `fairctl backup
// run|schedule|list|verify|keys`. From the administrator's machine they
// reach the installation as install does (the decisions file names the
// database, the stores and the key store); `backup run -in-cluster` is the
// fair-backup CronJob's, which reads its Secret volumes.

// backupEnv opens the cluster for a backup command (tests replace it).
var backupEnv = func(d *installer.Decisions, kf kubeFlags) (*provisionpkg.Env, error) {
	h := provisionpkg.NewHelm(kf.kubeconfig, kf.context)
	cfg, err := h.Getter.ToRESTConfig()
	if err != nil {
		return nil, fmt.Errorf("the cluster is unreachable: %w", err)
	}
	k, err := provisionpkg.NewKube(cfg)
	if err != nil {
		return nil, err
	}
	e := &provisionpkg.Env{Decisions: d, Cluster: k}
	if ks := d.KeyStore; ks.Kind == "openbao" && !d.Dependencies.OpenBao.Bundled {
		kv, err := credentials.NewOpenBao(ks.Address, d.Path(ks.CAFile), d.Path(ks.TokenFile))
		if err != nil {
			return nil, err
		}
		e.KV = kv
	}
	return e, nil
}

// backupCtx is a backup command's parsed line and its cluster.
type backupCtx struct {
	name string
	out  *installer.Output
	d    *installer.Decisions
	env  *provisionpkg.Env
	ctx  context.Context
	stop func()
}

func (b *backupCtx) close() {
	if b.env != nil {
		_ = b.env.Close(context.WithoutCancel(b.ctx))
	}
	b.stop()
}

func (b *backupCtx) fail(err error) int {
	return b.out.Fail(b.name, exitRefused, installer.CodeRefused, err.Error())
}

// backupSetup parses a backup command's line and opens the cluster.
// inCluster commands (the CronJob) open nothing here.
func backupSetup(e *env, name string, fs *flag.FlagSet, args []string, nargs int) (*backupCtx, int, bool) {
	o := outputFlags(fs)
	clusterFlags(fs)
	decisionsFlag(fs)
	inCluster := fs.Lookup("in-cluster")
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return nil, code, false
	}
	usage := "usage: fairctl " + name + " " + argsOf(name)
	if fs.NArg() != nargs {
		return nil, out.Fail(name, exitUsage, installer.CodeUsage, usage), false
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	b := &backupCtx{name: name, out: out, ctx: ctx, stop: stop}
	if inCluster != nil && inCluster.Value.String() == "true" {
		return b, 0, true
	}
	if fs.Lookup("decisions").Value.String() == "" {
		stop()
		return nil, out.Fail(name, exitUsage, installer.CodeUsage, "-decisions is required (it names the database, the stores and the key store)\n"+usage), false
	}
	d, code, ok := loadDecisions(out, name, fs.Lookup("decisions").Value.String())
	if !ok {
		stop()
		return nil, code, false
	}
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String()}
	env, err := backupEnv(d, kf)
	if err != nil {
		stop()
		return nil, out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error()), false
	}
	b.d, b.env = d, env
	return b, 0, true
}

func operatorActor(d *installer.Decisions) string {
	if d == nil || strings.TrimSpace(d.Operator) == "" {
		return "operator:unknown"
	}
	return "operator:" + strings.TrimSpace(d.Operator)
}

// directory opens a directory destination (created when missing).
func directory(dir string) (backup.Destination, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return backup.NewDirectory(dir)
}

func printResult(out *installer.Output, name string, r *backuprun.Result) int {
	if out.JSON {
		_ = out.Document(struct {
			Command string `json:"command"`
			OK      bool   `json:"ok"`
			*backuprun.Result
		}{name, true, r})
		return exitOK
	}
	out.Fact("set", r.SetID)
	out.Fact("purpose", r.Purpose)
	out.Fact("point in time", r.PointInTime.Format(time.RFC3339))
	out.Fact("destination", r.Destination)
	out.Fact("manifest digest", r.ManifestDigest)
	out.Fact("components", strings.Join(r.Components, ", "))
	if r.Purpose == backup.PurposeData {
		out.Fact("objects", fmt.Sprint(r.Objects))
	}
	out.Line("verified: the manifest signature and every chunk were read back and digested")
	return exitOK
}

func backupRunCmd(e *env, args []string) int {
	const name = "backup run"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	to := fs.String("to", "", "write the backup set to DIR (removable media: the PostgreSQL backups are copied in)")
	pkg := fs.String("package", "", "the release package (its platforms.json joins the configuration)")
	fs.Bool("in-cluster", false, "run as the fair-backup CronJob (its Secret volumes)")
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	ctx := b.ctx
	var j *backuprun.Job
	if b.env == nil { // in cluster
		job, conn, err := backuprun.FromEnv(ctx, os.Getenv)
		if err != nil {
			return b.fail(err)
		}
		defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
		if os.Getenv(backuprun.EnvBundledPG) == "true" {
			cfg, err := rest.InClusterConfig()
			if err != nil {
				return b.fail(err)
			}
			k, err := provisionpkg.NewKube(cfg)
			if err != nil {
				return b.fail(err)
			}
			job.PG, job.BaseBackup = job.Destination, backuprun.BaseBackup(k, nil, 0, 0)
		}
		j = job
	} else {
		s, err := b.env.BackupSources(ctx, false)
		if err != nil {
			return b.fail(err)
		}
		defer func() { _ = s.DB.Close(context.WithoutCancel(ctx)) }()
		j = &backuprun.Job{DB: s.DB, Destination: s.Bucket, Stores: s.Stores, BackupKey: s.BackupKey, Signer: s.Signer,
			Actor: operatorActor(b.d), Origin: backuprun.OriginManual, Files: map[string][]byte{}}
		if s.BaseBackup != nil {
			j.PG, j.BaseBackup = s.Bucket, s.BaseBackup
		}
		if *to != "" {
			d, err := directory(*to)
			if err != nil {
				return b.fail(err)
			}
			j.Destination, j.Embed = d, j.PG != nil
		}
		if raw, err := os.ReadFile(fs.Lookup("decisions").Value.String()); err == nil {
			j.Files["decisions"] = raw
		}
		if *pkg != "" {
			if raw, err := os.ReadFile(*pkg + "/platforms.json"); err == nil {
				j.Files["platforms"] = raw
			}
		}
	}
	j.Release = version
	if !b.out.JSON {
		j.Log = func(f string, a ...any) { b.out.Line(f, a...) }
	}
	r, err := backuprun.Run(ctx, *j)
	if err != nil {
		return b.fail(err)
	}
	return printResult(b.out, name, r)
}

func backupKeysCmd(e *env, args []string) int {
	const name = "backup keys"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	to := fs.String("to", "", "the directory the key snapshot is written to (apart from the data sets)")
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	if *to == "" {
		return b.out.Fail(name, exitUsage, installer.CodeUsage, "-to is required\nusage: fairctl "+name+" "+argsOf(name))
	}
	ctx := b.ctx
	s, err := b.env.BackupSources(ctx, true)
	if err != nil {
		return b.fail(err)
	}
	defer func() { _ = s.DB.Close(context.WithoutCancel(ctx)) }()
	secrets, err := b.env.KeySecrets(ctx)
	if err != nil {
		return b.fail(err)
	}
	d, err := directory(*to)
	if err != nil {
		return b.fail(err)
	}
	r, err := backuprun.Keys(ctx, backuprun.KeysJob{DB: s.DB, Destination: d, EscrowKey: s.EscrowKey, Signer: s.Signer, Secrets: secrets,
		Release: version, Actor: operatorActor(b.d)})
	if err != nil {
		return b.fail(err)
	}
	return printResult(b.out, name, r)
}

func backupListCmd(e *env, args []string) int {
	const name = "backup list"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	n := fs.Int("n", 50, "how many sets, newest first")
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	conn, err := b.env.MigratorConn(b.ctx)
	if err != nil {
		return b.out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
	}
	defer func() { _ = conn.Close(context.WithoutCancel(b.ctx)) }()
	rs, err := backuprun.List(b.ctx, conn, *n)
	if err != nil {
		return b.fail(err)
	}
	if b.out.JSON {
		_ = b.out.Document(struct {
			Command string             `json:"command"`
			OK      bool               `json:"ok"`
			Sets    []backuprun.Record `json:"sets"`
		}{name, true, rs})
		return exitOK
	}
	if len(rs) == 0 {
		b.out.Line("no backup sets are recorded")
	}
	for _, r := range rs {
		t := "-"
		if r.PointInTime != nil {
			t = r.PointInTime.Format(time.RFC3339)
		}
		b.out.Line("%s  %-5s  %-9s  %-9s  T=%s  %s", r.SetID, r.Purpose, r.Origin, r.State, t, r.Destination)
	}
	return exitOK
}

func backupVerifyCmd(e *env, args []string) int {
	const name = "backup verify"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dir := fs.String("dir", "", "the directory holding the set (default: the backup bucket)")
	b, code, ok := backupSetup(e, name, fs, args, 1)
	if !ok {
		return code
	}
	defer b.close()
	ctx := b.ctx
	id := fs.Arg(0)
	s, err := b.env.BackupSources(ctx, true)
	if err != nil {
		return b.fail(err)
	}
	defer func() { _ = s.DB.Close(context.WithoutCancel(ctx)) }()
	rec, err := backuprun.Get(ctx, s.DB, id)
	if err != nil {
		return b.fail(err)
	}
	j := backuprun.VerifyJob{DB: s.DB, Destination: s.Bucket, WrappingKey: s.BackupKey, PG: s.Bucket, SetID: id}
	if rec.Purpose == backup.PurposeKeys {
		j.WrappingKey = s.EscrowKey
	}
	if *dir != "" {
		if j.Destination, err = backup.NewDirectory(*dir); err != nil {
			return b.fail(err)
		}
	}
	v, err := backuprun.Verify(ctx, j)
	if err != nil {
		return b.out.Fail(name, exitRefused, installer.CodeRefused, "the set does not verify: "+err.Error())
	}
	if b.out.JSON {
		_ = b.out.Document(struct {
			Command string `json:"command"`
			OK      bool   `json:"ok"`
			*backuprun.Verification
		}{name, true, v})
		return exitOK
	}
	b.out.Fact("set", id)
	b.out.Fact("manifest digest", *rec.ManifestDigest)
	b.out.Fact("chunks", fmt.Sprint(v.Report.Chunks))
	if v.PostgresSets > 0 {
		b.out.Fact("postgres sets", fmt.Sprint(v.PostgresSets))
	}
	b.out.Line("verified: signed by the recorded key, the recorded digest, every chunk authenticated")
	return exitOK
}

func backupScheduleCmd(e *env, args []string) int {
	const name = "backup schedule"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cron := fs.String("cron", backuprun.DefaultSchedule, "when the fair-backup CronJob runs (five cron fields, UTC)")
	image := fs.String("image", "", "the fairctl image by digest (default: the installed release's)")
	b, code, ok := backupSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	defer b.close()
	d := b.d
	if d.KeyStore.Kind == "openbao" {
		return b.out.Fail(name, exitRefused, installer.CodeRefused,
			"backup schedule needs Kubernetes Secrets as the key store; with OpenBao run fairctl backup run from the administrator's machine")
	}
	ctx := b.ctx
	img := *image
	if img == "" {
		var err error
		if img, err = fairctlImage(ctx, b.env.Cluster); err != nil {
			return b.fail(err)
		}
	}
	st := d.Dependencies.ObjectStore
	spec := backuprun.CronJobSpec{Schedule: *cron, Image: img, StoreRegion: st.Region, BundledPostgres: d.Dependencies.Postgres.Bundled,
		Buckets: map[string]string{"audit-store": st.AuditBucket, "report-store": st.ReportBucket, "backup-store": st.BackupBucketName()}}
	if st.WORMBucket != "" {
		spec.Buckets["audit-worm"] = st.WORMBucket
	}
	if st.Bundled {
		spec.StoreEndpoint = "versitygw.fair-objects.svc:443"
	} else {
		spec.StoreEndpoint = strings.TrimPrefix(st.Endpoint, "https://")
	}
	if pg := d.Dependencies.Postgres; pg.Bundled {
		spec.DBHost, spec.Database = "fair-db-rw.fair-data.svc", "fair"
	} else {
		spec.DBHost, spec.Database = pg.Host, pg.Database
	}
	cj, err := backuprun.CronJob(spec)
	if err != nil {
		return b.out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	if err := b.env.Cluster.Apply(ctx, []map[string]any{cj}); err != nil {
		return b.fail(err)
	}
	if b.out.JSON {
		_ = b.out.Document(map[string]any{"command": name, "ok": true, "cronjob": backuprun.CronJobNamespace + "/" + backuprun.CronJobName,
			"schedule": *cron, "image": img})
		return exitOK
	}
	b.out.Fact("cronjob", backuprun.CronJobNamespace+"/"+backuprun.CronJobName)
	b.out.Fact("schedule", *cron)
	b.out.Fact("image", img)
	return exitOK
}

// fairctlImage is the installed release's fairctl image: the registry the
// platform's images come from (iam's) with fairctl's digest from the
// release manifest the installer wrote (fair-release-manifest).
func fairctlImage(ctx context.Context, c provisionpkg.Cluster) (string, error) {
	dep, ok, err := c.Get(ctx, "apps/v1", "Deployment", credentials.NSPlatform, "iam")
	if err != nil || !ok {
		return "", errors.Join(errors.New("the iam Deployment is not installed"), err)
	}
	var iamImage string
	if cs, _ := digPath(dep, "spec", "template", "spec", "containers").([]any); len(cs) > 0 {
		iamImage, _ = digPath(cs[0], "image").(string)
	}
	prefix, _, found := strings.Cut(iamImage, "/fair-iam@")
	if !found {
		return "", fmt.Errorf("iam's image %q is not a release image", iamImage)
	}
	cm, ok, err := c.GetConfigMap(ctx, credentials.NSPlatform, "fair-release-manifest")
	if err != nil || !ok {
		return "", errors.Join(errors.New("the release manifest is not installed"), err)
	}
	var m struct {
		Images map[string]string `json:"images"`
	}
	if err := json.Unmarshal([]byte(cm["release-manifest.json"]), &m); err != nil {
		return "", fmt.Errorf("the release manifest: %w", err)
	}
	_, digest, found := strings.Cut(m.Images["fairctl"], "@")
	if !found {
		return "", errors.New("the release manifest names no fairctl image")
	}
	return prefix + "/fair-fairctl@" + digest, nil
}

func digPath(v any, path ...string) any {
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}
