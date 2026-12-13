// Command pgbackup is the bundled PostgreSQL's backup plugin for
// CloudNativePG (F-014 T-24; design §3.11, D-OQ2; internal/pgbackup):
//
//	pgbackup operator      the operator process: a Deployment beside the
//	                       CloudNativePG operator in fair-data, gRPC over
//	                       mutual TLS 1.3 on :9090 (FAIR_PGBACKUP_LISTEN),
//	                       injecting the sidecar into the instance pods
//	pgbackup instance      the sidecar in each instance pod: WAL archiving
//	                       and base backups on /plugins/pgbackup.fair-platform.io
//	pgbackup healthcheck   exit 0 when the sidecar's socket answers (its
//	                       startup probe)
//
// The operator process reads its certificate from /tls/server (tls.crt,
// tls.key: Secret pgbackup-tls) and the CloudNativePG operator's client
// certificate from /tls/client/tls.crt (Secret pgbackup-client-tls), and
// the sidecar image and destination from FAIR_PGBACKUP_IMAGE and
// FAIR_BACKUP_STORE_*. The sidecar reads its keys and store credentials
// from /pgbackup.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cloudnative-pg/cnpg-i/pkg/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/rformer/fair-app/internal/pgbackup"
)

var version = "dev"

func main() {
	pgbackup.Version = version
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "pgbackup")
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch mode {
	case "operator":
		err = runOperator(ctx, log)
	case "instance":
		err = runInstance(ctx, log)
	case "healthcheck":
		err = healthcheck(ctx, pgbackup.SocketDir)
	default:
		fmt.Fprintln(os.Stderr, "usage: pgbackup operator|instance|healthcheck")
		os.Exit(2)
	}
	if err != nil {
		log.Error("pgbackup", "error", err)
		os.Exit(1)
	}
}

func runOperator(ctx context.Context, log *slog.Logger) error {
	image := os.Getenv(pgbackup.EnvSidecarImage)
	if image == "" {
		return errors.New(pgbackup.EnvSidecarImage + " is required (the sidecar's image)")
	}
	conf, err := pgbackup.OperatorTLS("/tls/server/tls.crt", "/tls/server/tls.key", "/tls/client/tls.crt")
	if err != nil {
		return err
	}
	addr := os.Getenv("FAIR_PGBACKUP_LISTEN")
	if addr == "" {
		addr = ":9090"
	}
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	s := pgbackup.NewOperatorServer(conf, &pgbackup.Operator{Sidecar: pgbackup.Sidecar{Image: image, Env: pgbackup.SidecarEnv(os.Getenv)}})
	go func() { <-ctx.Done(); s.GracefulStop() }()
	log.Info("operator process listening", "addr", addr)
	return s.Serve(lis)
}

func runInstance(ctx context.Context, log *slog.Logger) error {
	cfg := pgbackup.ConfigFromEnv(os.Getenv)
	cfg.Log = log
	i, err := pgbackup.NewInstance(cfg)
	if err != nil {
		return err
	}
	lis, err := pgbackup.Listen(pgbackup.SocketDir)
	if err != nil {
		return err
	}
	s := pgbackup.NewInstanceServer(i)
	go func() { <-ctx.Done(); s.GracefulStop() }()
	log.Info("instance sidecar listening", "socket", filepath.Join(pgbackup.SocketDir, pgbackup.PluginName))
	return s.Serve(lis)
}

func healthcheck(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, pgbackup.PluginName), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	r, err := identity.NewIdentityClient(conn).Probe(ctx, &identity.ProbeRequest{})
	if err != nil {
		return err
	}
	if !r.GetReady() {
		return errors.New("not ready")
	}
	return nil
}
