package provision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/kube"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/preflight"
)

// F-014 T-28 (AC-31, AC-33; design §3.10): what fairctl upgrade and
// rollback change in the cluster besides install's steps (which an upgrade
// runs again: Credentials, Database, Provision, Chart, each idempotent).

// PreviousManifestConfigMap keeps the release manifest of the release an
// upgrade left (public: the signed manifest, its signature and the release
// key), so that a rollback gives the posture scanner the previous release's
// manifest again (the chart's fair-release-manifest object is empty, so
// helm rollback does not restore it).
const PreviousManifestConfigMap = "fair-release-manifest-previous"

// KeepPreviousManifest copies the installed fair-release-manifest into
// fair-release-manifest-previous, once per upgrade: an existing copy of
// another release than the installed one is replaced.
func (e *Env) KeepPreviousManifest(ctx context.Context) error {
	cur, ok, err := e.Cluster.GetConfigMap(ctx, credentials.NSPlatform, "fair-release-manifest")
	if err != nil {
		return err
	}
	if !ok || cur["release-manifest.json"] == "" {
		return errors.New("provision: the installed release manifest (ConfigMap fair-release-manifest) is missing")
	}
	data := map[string]string{}
	for _, k := range ReleaseManifestFiles {
		if cur[k] == "" {
			return fmt.Errorf("provision: fair-release-manifest lacks %s", k)
		}
		data[k] = cur[k]
	}
	if err := e.Cluster.ApplyConfigMap(ctx, credentials.NSPlatform, PreviousManifestConfigMap,
		map[string]string{"app.kubernetes.io/name": PreviousManifestConfigMap, "app.kubernetes.io/part-of": "fair-platform",
			"app.kubernetes.io/managed-by": FieldManager}, data); err != nil {
		return err
	}
	e.fact("previous release manifest", "kept in ConfigMap "+PreviousManifestConfigMap+" for a rollback")
	return nil
}

// PreviousRelease reads the kept previous release: its version (from the
// manifest) and the manifest's SHA-256.
func (e *Env) PreviousRelease(ctx context.Context) (release, manifestDigest string, data map[string]string, err error) {
	data, ok, err := e.Cluster.GetConfigMap(ctx, credentials.NSPlatform, PreviousManifestConfigMap)
	if err != nil {
		return "", "", nil, err
	}
	if !ok || data["release-manifest.json"] == "" {
		return "", "", nil, errors.New("provision: no previous release is kept (ConfigMap " + PreviousManifestConfigMap + "): nothing to roll back to")
	}
	var m struct {
		Release string `json:"release"`
	}
	if err := json.Unmarshal([]byte(data["release-manifest.json"]), &m); err != nil || m.Release == "" {
		return "", "", nil, errors.New("provision: the kept previous release manifest names no release")
	}
	sum := sha256.Sum256([]byte(data["release-manifest.json"]))
	return m.Release, hex.EncodeToString(sum[:]), data, nil
}

// RestorePreviousManifest writes the kept manifest back into
// fair-release-manifest (after helm rollback).
func (e *Env) RestorePreviousManifest(ctx context.Context, data map[string]string) error {
	out := map[string]string{}
	for _, k := range ReleaseManifestFiles {
		out[k] = data[k]
	}
	return e.Cluster.ApplyConfigMap(ctx, credentials.NSPlatform, "fair-release-manifest",
		map[string]string{"app.kubernetes.io/name": "fair-release-manifest", "app.kubernetes.io/part-of": "fair-platform"}, out)
}

// Rollback returns the chart to its previous revision (helm rollback,
// waiting for the workloads). Hooks are off: the previous release's
// iam-migrate must never sync its older catalog over the newer schema, and
// the schema stays (expand then contract, ADR-005 amendment 2).
func (h *Helm) Rollback(_ context.Context) (int, error) {
	if h.Getter == nil {
		return 0, errors.New("provision: no Kubernetes configuration for Helm")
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
	rb := action.NewRollback(cfg)
	rb.Version = 0 // the previous revision
	rb.DisableHooks = true
	rb.WaitStrategy, rb.WaitForJobs, rb.Timeout = kube.StatusWatcherStrategy, true, timeout
	rb.ServerSideApply = "false"
	if err := rb.Run(ReleaseName); err != nil {
		return 0, fmt.Errorf("provision: helm rollback: %w", err)
	}
	hist := action.NewHistory(cfg)
	hist.Max = 1
	rels, err := hist.Run(ReleaseName)
	if err != nil || len(rels) == 0 {
		return 0, err
	}
	return revisionOf(rels[len(rels)-1]), nil
}

// UpgradeDependencies gives an upgrade's preflight the bundled
// dependencies' connections (design §3.7: an upgrade assesses them as
// drift, and F-014 T-15's checks need a connection). It opens a
// port-forward to each bundled PostgreSQL, NATS and object store, and
// writes their administrative credentials and CAs, read from the
// installation's Secrets, at 0600 into dir. dir is a 0700 directory that
// the caller removes after the preflight; the checks read files, as they
// do for brought dependencies, whose files come from the decisions. stop
// ends the forwards.
func (e *Env) UpgradeDependencies(ctx context.Context, deps *preflight.Dependencies, dir string) (stop func(), err error) {
	var stops []func()
	stop = func() {
		for _, s := range stops {
			s()
		}
	}
	defer func() {
		if err != nil {
			stop()
		}
	}()
	write := func(name string, b []byte) (string, error) {
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, b, 0o600) // #nosec G703 -- the caller's private directory
	}
	forward := func(ns, svc string, port int) (int, error) {
		addr, s, err := e.forwardEach(ctx, ns, svc, port)
		if err != nil {
			return 0, err
		}
		stops = append(stops, s)
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(p)
	}
	if deps.Postgres.Bundled {
		port, err := forward(credentials.NSData, "fair-db-rw", 5432)
		if err != nil {
			return stop, err
		}
		su, err := e.entry(ctx, credentials.NSData, "fair-db-superuser")
		if err != nil {
			return stop, err
		}
		ca, err := secretData(ctx, e.Cluster, credentials.NSData, "fair-db-server-ca", "ca.crt")
		if err != nil {
			return stop, err
		}
		pw, err := write("postgres-password", su["password"])
		if err != nil {
			return stop, err
		}
		caf, err := write("postgres-ca.crt", ca)
		if err != nil {
			return stop, err
		}
		deps.Postgres.Host, deps.Postgres.Port, deps.Postgres.Database = "localhost", port, "fair"
		deps.Postgres.AdminUser, deps.Postgres.AdminPasswordFile, deps.Postgres.CAFile = string(su["username"]), pw, caf
	}
	if deps.NATS.Bundled {
		port, err := forward(credentials.NSPlatform, "nats", 4222)
		if err != nil {
			return stop, err
		}
		ca, err := secretData(ctx, e.Cluster, credentials.NSPlatform, "nats-tls", "ca.crt")
		if err != nil {
			return stop, err
		}
		seed, err := secretData(ctx, e.Cluster, credentials.NSPlatform, "fair-nats-signing", "account.nk")
		if err != nil {
			return stop, err
		}
		creds, err := credentials.InstallerNATSCreds(seed, e.now(), time.Hour)
		if err != nil {
			return stop, err
		}
		caf, err := write("nats-ca.crt", ca)
		if err != nil {
			return stop, err
		}
		cf, err := write("nats.creds", creds)
		if err != nil {
			return stop, err
		}
		deps.NATS.URL, deps.NATS.CAFile, deps.NATS.CredentialsFile = "tls://localhost:"+strconv.Itoa(port), caf, cf
	}
	if deps.ObjectStore.Bundled {
		port, err := forward(credentials.NSObjects, "versitygw", 443)
		if err != nil {
			return stop, err
		}
		root, err := e.entry(ctx, credentials.NSObjects, "versitygw-root")
		if err != nil {
			return stop, err
		}
		ca, err := secretData(ctx, e.Cluster, credentials.NSObjects, "versitygw-tls", "ca.crt")
		if err != nil {
			return stop, err
		}
		ak, err := write("store-access-key", root["access-key-id"])
		if err != nil {
			return stop, err
		}
		sk, err := write("store-secret-key", root["secret-access-key"])
		if err != nil {
			return stop, err
		}
		caf, err := write("store-ca.crt", ca)
		if err != nil {
			return stop, err
		}
		deps.ObjectStore.Endpoint, deps.ObjectStore.AccessKeyFile, deps.ObjectStore.SecretKeyFile, deps.ObjectStore.CAFile =
			"https://localhost:"+strconv.Itoa(port), ak, sk, caf
	}
	return stop, nil
}

// forwardSpares is how many port-forwards forwardEach keeps ready.
const forwardSpares = 4

// forwardEach listens on 127.0.0.1 and gives every accepted connection its
// own port-forward to the service. The preflight's checks connect
// concurrently, and some of them (TLS probes) are reset by the server on
// purpose. The kubelet ends a whole port-forward session when one of its
// streams is reset, so connections that share a session would fail
// together. Forwards are opened ahead (forwardSpares), so a connection
// does not wait for one: protocol probes time their first bytes.
func (e *Env) forwardEach(ctx context.Context, ns, svc string, port int) (string, func(), error) {
	type fwd struct {
		addr string
		stop func()
	}
	open := func(c context.Context) (fwd, error) {
		addr, stop, err := e.Cluster.Forward(c, ns, svc, port)
		return fwd{addr, stop}, err
	}
	first, err := open(ctx) // the service is reachable at all
	if err != nil {
		return "", nil, err
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		first.stop()
		return "", nil, err
	}
	fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	spares := make(chan fwd, forwardSpares)
	spares <- first
	go func() { // keep spares ready until stopped
		for {
			f, err := open(fctx)
			if err != nil {
				if fctx.Err() != nil {
					return
				}
				time.Sleep(time.Second)
				continue
			}
			if fctx.Err() != nil {
				f.stop()
				return
			}
			select {
			case spares <- f:
			case <-fctx.Done():
				f.stop()
				return
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				var f fwd
				select {
				case f = <-spares:
				case <-fctx.Done():
					return
				}
				defer f.stop()
				var d net.Dialer
				r, err := d.DialContext(fctx, "tcp", f.addr)
				if err != nil {
					return
				}
				defer func() { _ = r.Close() }()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(r, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, r); done <- struct{}{} }()
				select {
				case <-done:
				case <-fctx.Done():
				}
			}()
		}
	}()
	return l.Addr().String(), func() {
		cancel()
		_ = l.Close()
		for {
			select {
			case f := <-spares:
				f.stop()
			default:
				return
			}
		}
	}, nil
}
