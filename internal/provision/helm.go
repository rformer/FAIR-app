package provision

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/kube"
	releasev1 "helm.sh/helm/v4/pkg/release/v1"
	"helm.sh/helm/v4/pkg/storage/driver"
	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/preflight"
)

// ReleaseName is the chart's Helm release in fair-platform.
const ReleaseName = "fair"

// Helm is ReleaseInstaller with the Helm SDK (ADR-019; linked into fairctl
// only): install when the release does not exist, else upgrade; hooks
// run (the in-cluster preflight, iam migrate) and the install waits for the
// workloads and Jobs. Objects fairctl applied before the chart (the
// namespaces, the bundled dependencies) are adopted (TakeOwnership).
// Client-side apply, so an upgrade never resets what fairctl wrote into an
// object the chart leaves empty (fair-release-manifest's data).
type Helm struct {
	Getter  genericclioptions.RESTClientGetter
	Timeout time.Duration // default 15 minutes
	Logger  *slog.Logger  // nil: discard
}

// NewHelm returns the installer for the administrator's kubeconfig.
func NewHelm(kubeconfig, context string) *Helm {
	f := genericclioptions.NewConfigFlags(false)
	f.KubeConfig, f.Context = &kubeconfig, &context
	ns := credentials.NSPlatform
	f.Namespace = &ns
	return &Helm{Getter: f}
}

// InstallOrUpgrade implements ReleaseInstaller.
func (h *Helm) InstallOrUpgrade(ctx context.Context, chartPath string, values map[string]any) (int, error) {
	if h.Getter == nil {
		return 0, errors.New("provision: no Kubernetes configuration for Helm")
	}
	ch, err := loader.Load(chartPath)
	if err != nil {
		return 0, fmt.Errorf("provision: the chart: %w", err)
	}
	cfg := action.NewConfiguration()
	if h.Logger != nil {
		cfg.SetLogger(h.Logger.Handler())
	} else {
		cfg.SetLogger(slog.DiscardHandler)
	}
	if err := cfg.Init(h.Getter, credentials.NSPlatform, "secret"); err != nil {
		return 0, fmt.Errorf("provision: Helm: %w", err)
	}
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 15 * time.Minute
	}
	hist := action.NewHistory(cfg)
	hist.Max = 1
	if _, err := hist.Run(ReleaseName); errors.Is(err, driver.ErrReleaseNotFound) {
		in := action.NewInstall(cfg)
		in.ReleaseName, in.Namespace = ReleaseName, credentials.NSPlatform
		in.TakeOwnership, in.ServerSideApply = true, false
		in.WaitStrategy, in.WaitForJobs, in.Timeout = kube.StatusWatcherStrategy, true, timeout
		in.Labels = map[string]string{"app.kubernetes.io/managed-by": FieldManager}
		rel, err := in.RunWithContext(ctx, ch, values)
		if err != nil {
			return 0, fmt.Errorf("provision: helm install: %w", err)
		}
		return revisionOf(rel), nil
	} else if err != nil {
		return 0, fmt.Errorf("provision: Helm history: %w", err)
	}
	up := action.NewUpgrade(cfg)
	up.Namespace = credentials.NSPlatform
	up.TakeOwnership, up.ServerSideApply = true, "false"
	up.WaitStrategy, up.WaitForJobs, up.Timeout = kube.StatusWatcherStrategy, true, timeout
	up.ResetValues = true
	rel, err := up.RunWithContext(ctx, ReleaseName, ch, values)
	if err != nil {
		return 0, fmt.Errorf("provision: helm upgrade: %w", err)
	}
	return revisionOf(rel), nil
}

// revisionOf reads a release's version through its accessor.
func revisionOf(r any) int {
	if rel, ok := r.(*releasev1.Release); ok && rel != nil {
		return rel.Version
	}
	return 0
}

// --- the network probe -----------------------------------------------------

// ProbeImage is the image the network probe runs: the release's fairctl
// image (the in-cluster preflight hook's).
func ProbeImage(release []map[string]any) (string, error) {
	return containerImage(release, "Job", credentials.NSPlatform, "fair-preflight", "preflight")
}

// The probe container's entry points (cmd/fairctl netprobe; the fairctl
// image's binary is /fairctl).
var (
	ProbeServe   = []string{"/fairctl", "netprobe", "serve", "-port", fmt.Sprint(preflight.ProbePort)}
	ProbeConnect = func(addr string) []string { return []string{"/fairctl", "netprobe", "connect", "-timeout", "5s", addr} }
)

// NetworkProbe returns the install-time network probe (T-14's
// RunNetworkProbe, D-OQ6) over the cluster with the release's fairctl
// image; egressTarget is the air-gapped mode's outside address ("": that
// step is skipped).
func NetworkProbe(c preflight.ProbeCluster, release []map[string]any, egressTarget string) (*preflight.ProbeOptions, error) {
	img, err := ProbeImage(release)
	if err != nil {
		return nil, err
	}
	return &preflight.ProbeOptions{Cluster: c, Image: img, Serve: ProbeServe, Connect: ProbeConnect, EgressTarget: egressTarget}, nil
}
