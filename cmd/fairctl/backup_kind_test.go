package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/objstore"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
	"github.com/rformer/fair-app/internal/restorerun"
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
// Then F-014 T-26's restore into a new cluster (restoreHalf).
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

	restoreHalf(t, ki, kube, db, src, keysDir, kr.SetID, held, report, until)
}

// restoreHalf is TestBackupRestore's F-014 T-26 half (F-014-AC-37, AC-38,
// AC-40; design §3.11): a set at T on removable media (fairctl backup run
// -to DIR, the database's backups embedded), a row written after T, then
// fairctl restore into a new kind cluster from that set and the key
// snapshot, with the key-escrow key and the backup signing public key the
// administrator kept apart. The same installation opens there: the row at
// T and not the one after, the licence valid, the keys the old cluster's
// (the backup signing key aside, which a restore generates anew), the
// audit store's object at a new version with its retention and legal
// hold, every workload ready. Then a MAC mismatch, a failing audit
// verification and a missing referenced object each keep it closed
// (fairctl restore verify), each named in the report.
func restoreHalf(t *testing.T, ki *installResult, kube *provisionpkg.Kube, db *pgx.Conn, src *provisionpkg.BackupSources, keysDir, keySet string,
	held, report objstore.Version, until time.Time) {
	k, start, dec, vars := ki.Env, ki.Start, ki.DecFile, ki.Vars
	ctx := context.Background()
	setDir := filepath.Join(ki.Tmp, "set")
	r := fairctl(t, vars, "backup", "run", "-decisions", dec, "-kubeconfig", k.kubeconfig, "-package", ki.Package, "-to", setDir, "-output", "json")
	if r.code != 0 {
		k.diagnose()
		t.Fatalf("backup run -to: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	var set backuprun.Result
	if err := json.Unmarshal([]byte(r.stdout), &set); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO public.t24_marker VALUES ('after T')"); err != nil {
		t.Fatal(err)
	}
	k.step("set on removable media", start)

	// What the administrator keeps apart from the sets.
	escrow, ok, err := kube.GetSecret(ctx, credentials.NSPlatform, "fair-backup-key-escrow")
	if err != nil || !ok {
		t.Fatalf("the key-escrow key: %v", err)
	}
	escrowFile := filepath.Join(ki.Tmp, "key-escrow.key")
	pub, err := x509.MarshalPKIXPublicKey(&src.Signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signingFile := filepath.Join(ki.Tmp, "backup-signing.pub")
	for f, b := range map[string][]byte{escrowFile: escrow.Data["key-escrow.key"], signingFile: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})} {
		if err := os.WriteFile(f, b, 0o600); err != nil { // #nosec G703 -- the test's temporary directory
			t.Fatal(err)
		}
	}
	oldSecrets := map[string]map[string][]byte{}
	cfg1, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cs1, err := kubernetes.NewForConfig(cfg1)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{credentials.NSPlatform, credentials.NSData, credentials.NSObjects} {
		ss, err := cs1.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ss.Items {
			oldSecrets[ns+"/"+x.Name] = x.Data
		}
	}

	// --- the new cluster ---------------------------------------------------------
	name2, kc2 := k.secondCluster("restore")
	k.step("new cluster "+name2, start)
	ip := func(cluster string) string {
		return strings.TrimSpace(k.must(time.Minute, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, cluster+"-control-plane"))
	}
	raw, err := os.ReadFile(dec) // #nosec G304 -- the test's decisions
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(strings.ReplaceAll(string(raw), ip(k.name)+"/32", ip(name2)+"/32"), k.name+"-", name2+"-")
	dec2 := filepath.Join(filepath.Dir(dec), "decisions-restore.yaml")
	if err := os.WriteFile(dec2, []byte(doc), 0o600); err != nil { // #nosec G703 -- the test's temporary directory
		t.Fatal(err)
	}
	vars2 := map[string]string{"KUBECONFIG": kc2}
	args := []string{"restore", "-decisions", dec2, "-package", ki.Package, "-key", ki.KeyFile, "-kubeconfig", kc2, "-backup", set.SetID,
		"-from", setDir, "-keys", keysDir, "-key-set", keySet, "-escrow-key", escrowFile, "-signing-key", signingFile, "-new-cluster"}
	// The new cluster's findings kind cannot meet (as at install), never the hard floor.
	r = fairctl(t, vars2, "preflight", "-decisions", dec2, "-package", ki.Package, "-key", ki.KeyFile, "-kubeconfig", kc2, "-output", "json")
	var pre preflightOutput
	if err := json.Unmarshal([]byte(r.stdout), &pre); err != nil || pre.Report == nil {
		t.Fatalf("preflight of the new cluster: %d %v\n%s\n%s", r.code, err, r.stdout, r.stderr)
	}
	for _, c := range pre.Report.Checks {
		for _, f := range c.Findings {
			if !f.NotAssessed && !f.HardFloor && !f.Overridden {
				args = append(args, "-override", c.ID+":"+f.Subject+"=kind test cluster ("+c.ID+"): the end-to-end restore test only")
			}
		}
	}

	// A set signed by another key than the trusted one is refused first.
	other := filepath.Join(ki.Tmp, "other.pub")
	ok2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	op, _ := x509.MarshalPKIXPublicKey(&ok2.PublicKey)
	_ = os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: op}), 0o600) // #nosec G703 -- the test's temporary directory
	bad := append(slices.Clone(args), "-signing-key", other)
	if r := fairctl(t, vars2, bad...); r.code == 0 || !strings.Contains(r.stderr, "signature") {
		t.Fatalf("a restore trusting another key: exit %d\n%s", r.code, r.stderr)
	}

	began := time.Now()
	r = fairctl(t, vars2, args...)
	k.step("fairctl restore", start)
	t.Logf("restore (%s):\n%s\n%s", time.Since(began).Round(time.Second), r.stdout, r.stderr)
	k2 := &kindEnv{t: t, root: k.root, tmp: k.tmp, name: name2, kubeconfig: kc2, p: k.p, network: k.network}
	if r.code != 0 {
		k2.diagnose()
		t.Fatalf("restore: exit %d", r.code)
	}
	for _, needle := range []string{string(escrow.Data["key-escrow.key"])} {
		if strings.Contains(r.stdout+r.stderr, strings.TrimSpace(needle)) {
			t.Error("the restore's output holds the key-escrow key")
		}
	}

	// --- the same installation, at T --------------------------------------------------
	cfg2, err := clientcmd.BuildConfigFromFlags("", kc2)
	if err != nil {
		t.Fatal(err)
	}
	cs2, err := kubernetes.NewForConfig(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	kube2, err := provisionpkg.NewKube(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	k2.ready(ctx, cs2)
	db2 := k2.superuser(ctx, kube2)
	defer func() { _ = db2.Close(context.WithoutCancel(ctx)) }()
	var rows, state, licence, inst string
	if err := db2.QueryRow(ctx, "SELECT string_agg(v, ',' ORDER BY v) FROM public.t24_marker").Scan(&rows); err != nil || rows != "before T" {
		t.Errorf("rows at T: %q %v", rows, err)
	}
	if err := db2.QueryRow(ctx, "SELECT install.state(), install.license_state(), (SELECT installation_id::text FROM install.installation)").
		Scan(&state, &licence, &inst); err != nil || state != "open" || (licence != "valid" && licence != "expiring") || inst != installationID(ctx, t, src.DB) {
		t.Errorf("state %q, licence %q, installation %q (%v)", state, licence, inst, err)
	}
	for _, typ := range []string{"restore.started", "restore.objects_mapped", "restore.verified"} {
		var n int
		_ = db2.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.record WHERE type = $1) + (SELECT count(*) FROM audit.intake WHERE body->>'type' = $1)`, typ).Scan(&n)
		if n == 0 {
			t.Errorf("no %s in the trail", typ)
		}
	}
	cnpgOwn := map[string]bool{"fair-db-app": true, "fair-db-ca": true, "fair-db-replication": true}
	for key, want := range oldSecrets {
		ns, n, _ := strings.Cut(key, "/")
		if strings.Contains(n, "backup-signing") || strings.Contains(n, "staging") {
			continue
		}
		got, ok, err := kube2.GetSecret(ctx, ns, n)
		if err != nil || !ok {
			continue // the old cluster's own (CloudNativePG's certificates, service account tokens)
		}
		// CloudNativePG makes its own Cluster's certificates and
		// credentials (fair-db-app, -ca, -replication) for each Cluster.
		if cnpgOwn[n] {
			continue
		}
		if strings.HasPrefix(n, "fair-") && !equalData(got.Data, want) {
			t.Errorf("Secret %s differs from the old cluster's", key)
		}
	}
	pe2 := &provisionpkg.Env{Decisions: mustDecisions(t, dec2), Cluster: kube2}
	defer func() { _ = pe2.Close(context.WithoutCancel(ctx)) }()
	src2, err := pe2.BackupSources(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src2.DB.Close(context.WithoutCancel(ctx)) }()
	var audit2, report2 *objstore.Store
	for _, s := range src2.Stores {
		switch s.Name {
		case "audit-store":
			audit2 = s.Store.(*objstore.Store)
		case "report-store":
			report2 = s.Store.(*objstore.Store)
		}
	}
	vs, err := audit2.List(ctx, held.Key)
	if err != nil || len(vs) != 1 {
		t.Fatalf("the held object in the new store: %v %v", vs, err)
	}
	if h, err := audit2.LegalHold(ctx, vs[0].Version); err != nil || !h {
		t.Errorf("legal hold %v %v", h, err)
	}
	if u, err := audit2.RetainedUntil(ctx, vs[0].Version); err != nil || u.Before(until) {
		t.Errorf("retained until %v (want %v) %v", u, until, err)
	}
	k.step("restored and checked", start)

	// --- the verification keeps it closed -------------------------------------------------
	verify := func(what, check string) {
		t.Helper()
		r := fairctl(t, vars2, "restore", "verify", "-decisions", dec2, "-package", ki.Package, "-key", ki.KeyFile, "-kubeconfig", kc2, "-output", "json")
		var st string
		_ = db2.QueryRow(ctx, "SELECT install.state()").Scan(&st)
		var rep restorerun.Report
		_ = json.Unmarshal([]byte(r.stdout), &rep)
		failed := false
		for _, c := range rep.Checks {
			failed = failed || (c.Name == check && !c.OK)
		}
		if r.code == 0 || st != "restoring" || !failed {
			t.Errorf("%s: exit %d, state %s\n%s\n%s", what, r.code, st, r.stdout, r.stderr)
		}
	}
	tamper := func(sql string) {
		t.Helper()
		if _, err := db2.Exec(ctx, "SET session_replication_role = replica; "+sql+"; RESET session_replication_role"); err != nil {
			t.Fatal(err)
		}
	}
	var orig string
	if err := db2.QueryRow(ctx, "SELECT value::text FROM posture.setting_value WHERE key = 'session.idle_timeout' AND bu_id IS NULL").Scan(&orig); err != nil {
		t.Fatal(err)
	}
	tamper(`UPDATE posture.setting_value SET value = '"1h0m0s"' WHERE key = 'session.idle_timeout' AND bu_id IS NULL`)
	verify("a MAC mismatch", "row_macs")
	tamper(`UPDATE posture.setting_value SET value = '` + orig + `' WHERE key = 'session.idle_timeout' AND bu_id IS NULL`)
	tamper(`UPDATE audit.record SET body = body || '\x20'::bytea WHERE seq = 2`)
	verify("a failing audit verification", "audit")
	tamper(`UPDATE audit.record SET body = substring(body FROM 1 FOR length(body) - 1) WHERE seq = 2`)
	if r := fairctl(t, vars2, "restore", "verify", "-decisions", dec2, "-package", ki.Package, "-key", ki.KeyFile, "-kubeconfig", kc2); r.code != 0 {
		t.Fatalf("after the repairs: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// A referenced report file whose version is gone.
	if _, err := db2.Exec(ctx, `INSERT INTO report.run (id, requested_by, bu_id, kind, formats, state, finished_at)
		VALUES ('9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d', (SELECT id FROM iam.app_user LIMIT 1), (SELECT id FROM iam.bu LIMIT 1), 'register', '{pdf}', 'succeeded', now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := db2.Exec(ctx, `INSERT INTO report.file (run_id, format, object_key, version_id, size, sha256)
		VALUES ('9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d', 'pdf', $1, 'gone', 13, encode(sha256('x'), 'hex'))`, report.Key); err != nil {
		t.Fatal(err)
	}
	_ = report2
	verify("a missing object", "objects")
	k.step("verification keeps it closed", start)
}

func mustDecisions(t *testing.T, path string) *installer.Decisions {
	t.Helper()
	d, err := installer.LoadDecisions(path)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func equalData(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if string(b[k]) != string(v) {
			return false
		}
	}
	return true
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
