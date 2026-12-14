package provision

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
)

type fakeUninstaller struct{ runs int }

func (u *fakeUninstaller) Uninstall(context.Context) (string, error) {
	u.runs++
	return "These resources were kept due to the resource policy: [Cluster] fair-db", nil
}

// scalingCluster adds WorkloadScaler to the fake cluster.
type scalingCluster struct {
	*fakeCluster
	scaled []string
}

func (s *scalingCluster) ScaleDeployments(_ context.Context, ns string) ([]string, error) {
	s.scaled = append(s.scaled, ns)
	return []string{"risk", "audit"}, nil
}

// F-014 T-30 (AC-47; design §3.14): uninstall removes the Helm release and
// the objects fairctl created (the hook's leftovers, the hook's decisions,
// the backup CronJob) and nothing that holds data: no Secret, no
// namespace, no database Cluster, no volume, no CustomResourceDefinition,
// no install record; what it keeps is listed by where it is, never with a
// credential.
func TestUninstallKeepsData(t *testing.T) {
	ctx := context.Background()
	for name, r := range map[string][]string{"brought": nil, "bundled": bundled} {
		t.Run(name, func(t *testing.T) {
			d := decisions(t, r...)
			e, c, _, _, _, _, _ := newEnv(t, d)
			if _, err := e.Credentials(ctx); err != nil {
				t.Fatal(err)
			}
			secrets := len(c.secrets.Writes)
			u := &fakeUninstaller{}
			info, err := e.Uninstall(ctx, u)
			if err != nil || u.runs != 1 || !strings.Contains(info, "kept") {
				t.Fatalf("uninstall: %v %d %q", err, u.runs, info)
			}
			for _, o := range FairctlObjects {
				if !slices.Contains(c.deleted, o.Kind+"/"+o.Namespace+"/"+o.Name) {
					t.Errorf("%s %s/%s not deleted", o.Kind, o.Namespace, o.Name)
				}
			}
			for _, k := range c.deleted {
				kind := strings.SplitN(k, "/", 2)[0]
				if slices.Contains([]string{"Secret", "Namespace", "Cluster", "PersistentVolumeClaim", "CustomResourceDefinition"}, kind) ||
					strings.HasSuffix(k, "/"+installer.StepConfigMap) {
					t.Errorf("uninstall deleted %s", k)
				}
			}
			if len(c.secrets.Writes) != secrets {
				t.Errorf("uninstall changed the key store: %v", c.secrets.Writes[secrets:])
			}
			kept, err := KeptOnUninstall(d)
			if err != nil {
				t.Fatal(err)
			}
			whats := map[string]bool{}
			for _, k := range kept {
				whats[k.What] = true
				if installer.LooksSecret(k.Where) || strings.Contains(k.Where, "pg-admin-password") || strings.Contains(k.Where, "brought-secret") {
					t.Errorf("kept item looks secret: %+v", k)
				}
			}
			for _, w := range []string{"the database", "the audit store", "the report store", "the backups", "the keys and credentials", "the install record"} {
				if !whats[w] {
					t.Errorf("%s is not reported kept: %v", w, kept)
				}
			}
		})
	}
}

// F-014 T-30 (AC-49): the writers stop (Deployments in fair-platform, the
// backup CronJob); the key store's entries are listed once each, the
// export key among them; destroying one removes it from its store; the
// export and backup signing keys are read from the key store.
func TestDecommissionKeys(t *testing.T) {
	ctx := context.Background()
	d := decisions(t, bundled...)
	e, c, _, _, _, _, _ := newEnv(t, d)
	if _, err := e.Credentials(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.StopWriters(ctx); err == nil {
		t.Error("a cluster that cannot scale stopped the writers")
	}
	sc := &scalingCluster{fakeCluster: c}
	e.Cluster = sc
	if err := e.StopWriters(ctx); err != nil || !slices.Equal(sc.scaled, []string{credentials.NSPlatform}) ||
		!slices.Contains(c.deleted, "CronJob/fair-platform/fair-backup") {
		t.Fatalf("stop: %v %v %v", err, sc.scaled, c.deleted)
	}
	ek, loc, err := e.ExportKey(ctx)
	if err != nil || ek == nil {
		t.Fatalf("export key: %v", err)
	}
	if _, err := e.BackupSigningPublic(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CheckpointKey(ctx); err != nil {
		t.Fatal(err)
	}
	ls, err := e.KeyLocations()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	export := false
	for _, l := range ls {
		if seen[l.Location.String()] {
			t.Errorf("%s listed twice", l.Location)
		}
		seen[l.Location.String()] = true
		export = export || l.Location == loc
	}
	if !export {
		t.Error("the export key is not among the key store's entries")
	}
	if err := e.DestroyKey(ctx, loc); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ExportKey(ctx); err == nil {
		t.Error("the export key is still delivered after it was destroyed")
	}
}
