package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/preflight"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
)

// F-014 T-18b: install steps 4 to 7 (internal/provision) for T-18a's
// runner: the credentials, the database roles, the buckets and streams,
// the chart. Each body is idempotent; the runner records the step states.
func init() { provision = provisionInstall }

// installProvisioning holds the clients and, once a step needs them, the
// verified package's render.
type installProvisioning struct {
	d    *installer.Decisions
	kf   kubeFlags
	kube *provisionpkg.Kube
	helm *provisionpkg.Helm

	once sync.Once
	envv *provisionpkg.Env
	err  error
}

func provisionInstall(_ *env, d *installer.Decisions, kf kubeFlags) (Provisioning, error) {
	h := provisionpkg.NewHelm(kf.kubeconfig, kf.context)
	cfg, err := h.Getter.ToRESTConfig()
	if err != nil {
		return Provisioning{}, fmt.Errorf("the cluster is unreachable: %w", err)
	}
	k, err := provisionpkg.NewKube(cfg)
	if err != nil {
		return Provisioning{}, err
	}
	p := &installProvisioning{d: d, kf: kf, kube: k, helm: h}
	steps := installrun.Steps{
		installer.StepCredentials: installrun.StepFunc(p.credentials),
		installer.StepDatabase:    installrun.StepFunc(p.database),
		installer.StepProvision:   installrun.StepFunc(p.provision),
		installer.StepChart:       installrun.StepFunc(p.chart),
	}
	return Provisioning{Steps: steps, DB: installrun.DatabaseFunc(p.migrator), Cluster: k, ConfigMaps: k, Close: p.close}, nil
}

// close revokes the bundled OpenBao's root token this run held.
func (p *installProvisioning) close(ctx context.Context) error {
	if p.envv == nil {
		return nil
	}
	return p.envv.Close(ctx)
}

// env builds the provisioning's environment: the package verified again
// (a resumed install may start here), its chart rendered with the
// decisions' values, the OpenBao clients for that key store.
func (p *installProvisioning) env(r *installrun.Run) (*provisionpkg.Env, error) {
	p.once.Do(func() {
		if p.kf.pkg == "" {
			p.err = fmt.Errorf("the provisioning needs the package: %w", installrun.ErrNotAvailable)
			return
		}
		v, err := verifyPackage(p.kf.pkg, p.kf.key)
		if err != nil {
			p.err = err
			return
		}
		values := installer.ChartValues(p.d)
		objs, err := preflight.RenderChart(v.chart, values, false)
		if err != nil {
			p.err = err
			return
		}
		rm := map[string][]byte{}
		for k, f := range map[string]string{"release-manifest.json": filepath.Join(v.dir, "release-manifest.json"),
			"release-manifest.json.sig": filepath.Join(v.dir, "release-manifest.json.sig"), "release-signing.pub": p.kf.key} {
			b, err := os.ReadFile(f) // #nosec G304 -- files of the verified package and the pinned key
			if err != nil {
				p.err = fmt.Errorf("the release manifest: %w", err)
				return
			}
			rm[k] = b
		}
		e := &provisionpkg.Env{Decisions: p.d, Cluster: p.kube, Release: objs, Helm: p.helm, ChartPath: v.chart, Values: values, ReleaseManifest: rm}
		if ks := p.d.KeyStore; ks.Kind == "openbao" && !p.d.Dependencies.OpenBao.Bundled {
			kv, err := credentials.NewOpenBao(ks.Address, p.d.Path(ks.CAFile), p.d.Path(ks.TokenFile))
			if err != nil {
				p.err = err
				return
			}
			admin, err := provisionpkg.NewBaoAdmin(ks.Address, p.d.Path(ks.CAFile), p.d.Path(ks.TokenFile))
			if err != nil {
				p.err = err
				return
			}
			e.KV, e.OpenBao = kv, admin
		}
		p.envv = e
	})
	if p.err != nil {
		return nil, p.err
	}
	if r != nil {
		p.envv.Out = r.Out
	}
	return p.envv, nil
}

func (p *installProvisioning) credentials(ctx context.Context, r *installrun.Run) error {
	e, err := p.env(r)
	if err != nil {
		return err
	}
	sum, err := e.Credentials(ctx)
	if err != nil {
		return err
	}
	var names []string
	for _, g := range sum.Groups {
		for _, en := range g.Entries {
			names = append(names, en.Location.String())
		}
	}
	if ob := p.d.Dependencies.OpenBao; ob.Bundled {
		sh := ob.Unseal.KeyShares()
		names = append(names, fmt.Sprintf("bundled OpenBao initialized and unsealed (%s; %d shares, threshold %d, at the custodian paths)",
			ob.Unseal.Method(), sh.Shares, sh.Threshold))
	}
	return r.RecordProvisioned(installer.StepCredentials, names)
}

func (p *installProvisioning) database(ctx context.Context, r *installrun.Run) error {
	e, err := p.env(r)
	if err != nil {
		return err
	}
	if err := e.Database(ctx); err != nil {
		return err
	}
	if err := r.RecordProvisioned(installer.StepDatabase, []string{"database roles (SCRAM-SHA-256)"}); err != nil {
		return err
	}
	// Design §3.4 (decided 2026-12-03; F-014 T-18d): the release's
	// migrations, then the installation, mode, MAC key and seed, before the
	// chart, so that every service starts during step 7.
	return installrun.Bootstrap(ctx, r)
}

func (p *installProvisioning) provision(ctx context.Context, r *installrun.Run) error {
	e, err := p.env(r)
	if err != nil {
		return err
	}
	if err := e.Provision(ctx); err != nil {
		return err
	}
	st := p.d.Dependencies.ObjectStore
	names := []string{"bucket " + st.AuditBucket, "bucket " + st.ReportBucket, "JetStream streams of fair-nats-streams"}
	if st.WORMBucket != "" {
		names = append(names, "bucket "+st.WORMBucket)
	}
	return r.RecordProvisioned(installer.StepProvision, names)
}

func (p *installProvisioning) chart(ctx context.Context, r *installrun.Run) error {
	e, err := p.env(r)
	if err != nil {
		return err
	}
	// The install's overrides and attestations for the chart's in-cluster
	// preflight (F-014 T-18d), written before helm install.
	e.HookDecisions = preflight.InstallDecisionsOf(p.d, r.AllOverrides())
	if err := e.Chart(ctx); err != nil {
		return err
	}
	return r.RecordProvisioned(installer.StepChart, []string{"ConfigMap " + preflight.InstallDecisionsConfigMap, "helm release " + provisionpkg.ReleaseName,
		"ConfigMap fair-release-manifest"})
}

// migrator connects as app_migrator (steps 5 and 8 to 10; a resumed
// install may start after step 5, so the environment is built here too).
func (p *installProvisioning) migrator(ctx context.Context) (*pgx.Conn, error) {
	e, err := p.env(nil)
	if err != nil {
		return nil, fmt.Errorf("the database connection (provisioning): %w", err)
	}
	return e.MigratorConn(ctx)
}
