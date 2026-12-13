package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/objstore"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
)

// F-014 T-24 (F-014-AC-35, AC-36, AC-37; design §3.11, D-OQ2): backups of a
// bundled installation on kind. Opt-in: FAIR_TEST_BACKUP_KIND=1 (CI job
// install-kind); needs docker and kind. It installs as TestInstallKind
// does, on its own cluster (installKind) with Kubernetes Secrets as the key
// store (the fair-backup CronJob mounts its keys as Secret volumes), then:
//
//   - writes data: a row in the database, an object in the report store and
//     one in the audit store under retention with a legal hold;
//   - fairctl backup run: a set at T whose PostgreSQL index pins the base
//     backup cmd/pgbackup wrote through CloudNativePG and every WAL set to
//     T (each read back and verified), with every store version up to T
//     listed with its retain-until and legal hold, and the configuration;
//     recorded verified in install.backup;
//   - fairctl backup verify (the recorded key and digest, every chunk, the
//     PostgreSQL sets) and list;
//   - fairctl backup keys: a key snapshot under the key-escrow key, apart;
//   - fairctl backup schedule, then one run of the fair-backup CronJob in
//     the cluster, recorded as a scheduled, verified set.
//
// Restoring is T-26's (TestBackupRestore grows its restore half there).
func TestBackupRestore(t *testing.T) {
	if os.Getenv("FAIR_TEST_BACKUP_KIND") != "1" {
		t.Skip("FAIR_TEST_BACKUP_KIND=1 runs backups of a bundled installation on kind (needs docker and kind)")
	}
	p := paramsFromEnv(t)
	if p.Cluster != clusterKind || p.Deps != depsBundled {
		t.Fatal("TestBackupRestore runs bundled on kind")
	}
	p.Prefix, p.KeyStore = "fair-backup-", "kubernetes-secrets"
	ki := installKind(t, p)
	k, start, dec, vars := ki.Env, ki.Start, ki.DecFile, ki.Vars
	ctx := context.Background()
	d, err := installer.LoadDecisions(dec)
	if err != nil {
		t.Fatal(err)
	}
	restCfg, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	kube, err := provisionpkg.NewKube(restCfg)
	if err != nil {
		t.Fatal(err)
	}
	pe := &provisionpkg.Env{Decisions: d, Cluster: kube}
	defer func() { _ = pe.Close(context.WithoutCancel(ctx)) }()
	src, err := pe.BackupSources(ctx, false)
	if err != nil {
		k.diagnose()
		t.Fatalf("backup sources: %v", err)
	}
	defer func() { _ = src.DB.Close(context.WithoutCancel(ctx)) }()

	// --- data before T ---------------------------------------------------------
	db := k.superuser(ctx, kube)
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	if _, err := db.Exec(ctx, "CREATE TABLE public.t24_marker (v text); INSERT INTO public.t24_marker VALUES ('before T')"); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	var auditStore, reportStore *objstore.Store
	for _, s := range src.Stores {
		switch s.Name {
		case "audit-store":
			auditStore = s.Store.(*objstore.Store)
		case "report-store":
			reportStore = s.Store.(*objstore.Store)
		}
	}
	if auditStore == nil || reportStore == nil {
		t.Fatalf("stores %v", src.Stores)
	}
	held, err := auditStore.Put(ctx, "t24/held", []byte("retained and held"), until)
	if err != nil {
		t.Fatal(err)
	}
	if err := auditStore.SetLegalHold(ctx, held, true); err != nil {
		t.Fatal(err)
	}
	report, err := reportStore.Put(ctx, "t24/report.pdf", []byte("%PDF-1.7 test"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	k.step("data written", start)

	// --- fairctl backup run ------------------------------------------------------
	r := fairctl(t, vars, "backup", "run", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-package", ki.Package, "-output", "json")
	k.step("fairctl backup run", start)
	if r.code != 0 {
		k.diagnose()
		t.Fatalf("backup run: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	var res backuprun.Result
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil {
		t.Fatalf("backup run output: %v\n%s", err, r.stdout)
	}
	for _, c := range []string{"postgres", "objects/audit-store", "objects/report-store", "configuration/install", "configuration/license",
		"configuration/decisions", "configuration/platforms"} {
		if !slices.Contains(res.Components, c) {
			t.Errorf("the set has no %s: %v", c, res.Components)
		}
	}
	var markerAt time.Time
	if err := db.QueryRow(ctx, "SELECT now()").Scan(&markerAt); err != nil {
		t.Fatal(err)
	}
	if res.PointInTime.IsZero() || res.PointInTime.After(time.Now().Add(time.Minute)) {
		t.Errorf("T = %v", res.PointInTime)
	}

	// The set at T as written: the index and the objects, each version
	// with its retain-until and legal hold.
	s, err := backup.Open(ctx, src.Bucket, res.SetID, backup.Trust{SigningKey: &src.Signer.PublicKey, WrappingKey: src.BackupKey,
		InstallationID: installationID(ctx, t, src.DB), Purpose: backup.PurposeData, ManifestDigest: res.ManifestDigest})
	if err != nil {
		t.Fatal(err)
	}
	if _, c, ok := s.Manifest().Component("postgres"); !ok || c.Kind != "pg-index" || c.Attributes["base_set_id"] == "" {
		t.Errorf("postgres component %+v", c)
	}
	find := func(comp, key, version string) *backup.StoredObject {
		_, c, ok := s.Manifest().Component(comp)
		if !ok {
			return nil
		}
		for i := range c.Objects {
			if c.Objects[i].Key == key && c.Objects[i].VersionID == version {
				return &c.Objects[i]
			}
		}
		return nil
	}
	if o := find("objects/audit-store", held.Key, held.VersionID); o == nil || !o.LegalHold || o.RetainUntil == nil || !o.RetainUntil.Equal(until) {
		t.Errorf("the held audit object is listed as %+v", o)
	}
	if o := find("objects/report-store", report.Key, report.VersionID); o == nil || o.LegalHold || o.RetainUntil != nil || o.Size != 13 {
		t.Errorf("the report object is listed as %+v", o)
	}
	_, ac, _ := s.Manifest().Component("objects/audit-store")
	t.Logf("set %s at T=%s: %d components, %d audit-store versions", res.SetID, res.PointInTime.Format(time.RFC3339), len(res.Components), len(ac.Objects))

	// --- verify and list -----------------------------------------------------------
	r = fairctl(t, vars, "backup", "verify", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-output", "json", res.SetID)
	if r.code != 0 {
		t.Fatalf("backup verify: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	var ver backuprun.Verification
	if err := json.Unmarshal([]byte(r.stdout), &ver); err != nil || ver.PostgresSets < 2 || ver.Record.State != "verified" {
		t.Fatalf("verification %v: %s", err, r.stdout)
	}
	r = fairctl(t, vars, "backup", "list", "-decisions", dec, "-kubeconfig", k.kubeconfig)
	if r.code != 0 || !strings.Contains(r.stdout, res.SetID) || !strings.Contains(r.stdout, "verified") {
		t.Fatalf("backup list: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	k.step("verified and listed", start)

	// --- the key snapshot, apart ------------------------------------------------------
	keysDir := filepath.Join(ki.Tmp, "keys")
	r = fairctl(t, vars, "backup", "keys", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-to", keysDir, "-output", "json")
	if r.code != 0 {
		t.Fatalf("backup keys: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	var kr backuprun.Result
	if err := json.Unmarshal([]byte(r.stdout), &kr); err != nil || kr.Purpose != backup.PurposeKeys || !slices.Contains(kr.Components, "backup-signing-public") {
		t.Fatalf("key snapshot %v: %s", err, r.stdout)
	}
	if _, err := backup.Open(ctx, mustDir(t, keysDir), kr.SetID, backup.Trust{SigningKey: &src.Signer.PublicKey, WrappingKey: src.BackupKey,
		InstallationID: installationID(ctx, t, src.DB), Purpose: backup.PurposeKeys}); err == nil {
		t.Error("the key snapshot opens with the backup key")
	}
	k.step("key snapshot", start)

	// --- the fair-backup CronJob ----------------------------------------------------------
	r = fairctl(t, vars, "backup", "schedule", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-cron", "30 3 * * *")
	if r.code != 0 {
		t.Fatalf("backup schedule: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	cj, err := cs.BatchV1().CronJobs(backuprun.CronJobNamespace).Get(ctx, backuprun.CronJobName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "fair-backup-now", Namespace: backuprun.CronJobNamespace, Labels: cj.Spec.JobTemplate.Labels},
		Spec: cj.Spec.JobTemplate.Spec}
	if _, err := cs.BatchV1().Jobs(backuprun.CronJobNamespace).Create(ctx, job, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Minute)
	for {
		j, err := cs.BatchV1().Jobs(backuprun.CronJobNamespace).Get(ctx, job.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if j.Status.Succeeded > 0 {
			break
		}
		if j.Status.Failed > 0 || time.Now().After(deadline) {
			k.diagnose()
			t.Fatalf("the scheduled backup did not succeed: %+v\n%v", j.Status, k.podLogs(ctx, cs))
		}
		time.Sleep(5 * time.Second)
	}
	rs, err := backuprun.List(ctx, src.DB, 10)
	if err != nil {
		t.Fatal(err)
	}
	scheduled := false
	for _, x := range rs {
		scheduled = scheduled || (x.Origin == backuprun.OriginScheduled && x.State == "verified")
	}
	if !scheduled {
		t.Errorf("no verified scheduled set: %+v", rs)
	}
	k.step("scheduled backup", start)
	_ = markerAt
}

func installationID(ctx context.Context, t *testing.T, db backuprun.DB) string {
	t.Helper()
	id, err := backuprun.InstallationID(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustDir(t *testing.T, dir string) backup.Destination {
	t.Helper()
	d, err := backup.NewDirectory(dir)
	if err != nil {
		t.Fatal(fmt.Errorf("directory %s: %w", dir, err))
	}
	return d
}
