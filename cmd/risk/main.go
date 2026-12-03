// Command risk runs the risk service (F-003): the Open FAIR data model's
// scenarios, library and controls (design §2).
//
// T-04 scaffold: hardened server with health and readiness, FIPS
// enforcement, structured logging, audit emission of lifecycle events, a
// database pool as app_rw (every risk table is under row-level security;
// design §2), and the install checks of design §7. Every replica serves
// the risk API (internal/riskapi; T-05).
//
//	risk                                  run the service
//	risk currency set CODE -operator NAME record the installation currency
//	                                      (ISO 4217; design §3.4), audited;
//	                                      refused once amounts are stored
//	risk currency show                    print it
//
// The currency commands run at install, as app_migrator acting as
// fair_owner (FAIR_MIGRATOR_PASSWORD_FILE and the libpq variables).
//
// Environment: as for every service (FAIR_ENV, FAIR_DEPLOYMENT_MODE,
// FAIR_LISTEN_ADDR, FAIR_TLS_CERT_FILE, FAIR_TLS_KEY_FILE, FAIR_REQUIRE_FIPS,
// ...), plus:
//
//	FAIR_DB_PASSWORD_FILE   app_rw's password (and the libpq variables)
//	FAIR_JWT_KEYS_DIR       the gateway's internal-JWT public keys, for the
//	                        risk API; required in production
//	FAIR_NATS_URL           NATS, for scope changes (the API's grant cache
//	                        otherwise refreshes on its own);
//	                        FAIR_NATS_CREDS_FILE, FAIR_NATS_CA_FILE optional
//	FAIR_ENGINE_ADDR        the simulation engine's gate, host:port (F-005
//	                        T-11), with FAIR_ENGINE_CLIENT_DIR (the client
//	                        certificate and the gate's pins); required in
//	                        production. Outside production unix:///path
//	                        reaches an engine's socket without a gate.
//	FAIR_ENGINE_IMAGE_DIGEST the engine image's sha256:<hex>, recorded on
//	                        every run (optional)
//	FAIR_ANALYSIS_WORKERS   simulations run at once by this replica (2)
//	FAIR_REPORT_STORE_*     the report store (F-010 T-05: BUCKET, ENDPOINT,
//	                        REGION, ACCESS_KEY_FILE, SECRET_KEY_FILE (or CREDENTIALS=web-identity, ADR-012 amendment 1),
//	                        CA_FILE): a versioned bucket; required in
//	                        production, with FAIR_REPORT_CONTEXT_KEY_FILE and
//	                        FAIR_REPORT_CONTEXT_KEY_ID_FILE (T-09: reports are
//	                        generated only with both)
//	FAIR_REPORT_WORKERS     reports generated at once by this replica (2)
package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/rformer/fair-app/internal/acceptance"
	"github.com/rformer/fair-app/internal/acceptanceapi"
	"github.com/rformer/fair-app/internal/analysis"
	"github.com/rformer/fair-app/internal/analysisapi"
	"github.com/rformer/fair-app/internal/api/enginev1"
	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/config"
	"github.com/rformer/fair-app/internal/dbconn"
	"github.com/rformer/fair-app/internal/enginetls"
	"github.com/rformer/fair-app/internal/estimate"
	"github.com/rformer/fair-app/internal/estimateapi"
	"github.com/rformer/fair-app/internal/frameworkapi"
	"github.com/rformer/fair-app/internal/importapi"
	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/keys"
	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/natspub"
	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/register"
	"github.com/rformer/fair-app/internal/registerapi"
	"github.com/rformer/fair-app/internal/reportapi"
	"github.com/rformer/fair-app/internal/reports"
	"github.com/rformer/fair-app/internal/risk"
	"github.com/rformer/fair-app/internal/riskapi"
	"github.com/rformer/fair-app/internal/server"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/authz"
	"github.com/rformer/fair-app/pkg/settings"
	"github.com/rformer/fair-app/pkg/telemetry"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const dbRole = "app_rw"

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "currency" {
		err = currency(os.Args[2:], os.Stdout)
	} else {
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "risk:", err)
		os.Exit(1)
	}
}

const currencyUsage = "usage: risk currency set CODE -operator NAME | risk currency show"

// currency records or shows the installation currency (design §3.4).
func currency(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "set" && args[0] != "show") {
		return errors.New(currencyUsage)
	}
	cmd := args[0]
	var code string
	rest := args[1:]
	if cmd == "set" {
		if len(rest) == 0 || rest[0] == "" || rest[0][0] == '-' {
			return errors.New(currencyUsage)
		}
		code, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("currency", flag.ContinueOnError)
	operator := fs.String("operator", "", "who records the currency (the install log and the audit trail)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New(currencyUsage)
	}
	if cmd == "set" && *operator == "" {
		return errors.New("-operator is required")
	}
	env := os.Getenv("FAIR_ENV")
	if env == "" {
		env = "production"
	}
	if (os.Getenv("FAIR_REQUIRE_FIPS") != "false" || env == "production") && !fips140.Enabled() {
		return errors.New("FIPS 140 mode is required but not enabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg, err := migrate.ConnConfig(env, os.Getenv("FAIR_MIGRATOR_PASSWORD_FILE"))
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if cmd == "show" {
		var c string
		if err := conn.QueryRow(ctx, "SELECT coalesce((SELECT currency FROM risk.instance), '')").Scan(&c); err != nil {
			return err
		}
		if c == "" {
			c = "(not set)"
		}
		_, err := fmt.Fprintln(out, c)
		return err
	}
	c, err := audit.DefaultCatalog()
	if err != nil {
		return err
	}
	// The install log, and the audit trail as fair_owner (F-002 T-06).
	emit := audit.WithTrail(audit.Validating{Next: audit.NewJSONLines(out), Catalog: c}, audit.Trail{DB: conn, Role: "fair_owner"})
	prev, err := risk.SetCurrency(ctx, conn, emit, code, *operator)
	if err != nil {
		return err
	}
	if prev == code {
		_, err = fmt.Fprintf(out, "the currency is %s already\n", code)
	}
	return err
}

func run() error {
	logger := slog.New(telemetry.Logs(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))).
		With("service", "risk", "version", version)
	// F-012 T-09: metrics and traces when FAIR_OTEL_ENDPOINT is set (off otherwise).
	tel, err := telemetry.Setup(context.Background(), "risk", version)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()
	slog.SetDefault(logger)

	cfg, err := config.Load("risk")
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	// F-001 T-41: key files are not open to other users.
	if err := keys.CheckMounted(cfg.Env, os.Getenv); err != nil {
		return err
	}
	// Constitution S2: refuse to run without the FIPS 140 module when required.
	if cfg.RequireFIPS && !fips140.Enabled() {
		return errors.New("FIPS 140 mode is required but not enabled (build with GOFIPS140 and run with GODEBUG=fips140=on)")
	}
	// Design §7: what the environment and deployment mode need.
	if err := risk.CheckInstall(risk.InstallCheck{Env: cfg.Env, Mode: cfg.DeploymentMode, Getenv: os.Getenv}); err != nil {
		return err
	}
	// F-010 T-05 (design §11): the report store and the report context key.
	if err := reports.CheckInstall(reports.InstallCheck{Env: cfg.Env, Mode: cfg.DeploymentMode, Getenv: os.Getenv}); err != nil {
		return err
	}
	// The risk API (T-05) verifies the gateway's internal JWTs.
	var jwtKeys *authz.LocalKeys
	if dir := os.Getenv("FAIR_JWT_KEYS_DIR"); dir != "" {
		k, err := authz.LoadLocalKeys(dir)
		if err != nil {
			return fmt.Errorf("FAIR_JWT_KEYS_DIR: %w", err)
		}
		jwtKeys = k
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// F-010 T-05: the report store must exist and be versioned (reports
	// are generated from T-09 on).
	var reportStore *objstore.Store
	if os.Getenv(reports.StorePrefix+"_BUCKET") != "" {
		if reportStore, err = reports.OpenStore(ctx, cfg.Env, os.Getenv); err != nil {
			return err
		}
		logger.Info("report store ready", "bucket", os.Getenv(reports.StorePrefix+"_BUCKET"))
	}

	pool, err := connect(ctx, cfg.Env)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := schemaReady(ctx, pool); err != nil {
		return err
	}
	if c, err := risk.Currency(ctx, pool); err != nil {
		return err
	} else if c == "" {
		logger.Warn("the installation currency is not set (risk currency set CODE): amounts cannot be saved until it is")
	} else {
		logger.Info("installation currency", "currency", c)
	}

	emitter, err := auditSink(cfg.Env, pool)
	if err != nil {
		return err
	}
	if err := emitter.Emit(ctx, audit.Event{Type: "service.started", Severity: audit.SeverityInfo, Actor: "system:risk",
		Attributes: map[string]string{"fips140": fmt.Sprint(fips140.Enabled()), "env": cfg.Env, "deployment_mode": cfg.DeploymentMode}}); err != nil {
		return fmt.Errorf("audit: %w", err) // audit failures fail closed (ADR-006)
	}

	// F-004's settings (design §7): registered with posture (retried until
	// the install is seeded), read as every service reads settings; the
	// service refuses to start while one of them is unbound.
	sc := settings.NewClient(settings.ClientOptions{Source: settings.DBSource{DB: pool}, Service: "risk", Instance: os.Getenv("POD_NAME")})
	// F-005's (design §7), F-007's and F-008's (design §4) likewise.
	riskDefs := append(append(append(append(settings.F004Defs(), settings.F005Defs()...), settings.F007Defs()...), settings.F008Defs()...), settings.F010Defs()...)
	riskDefs = append(riskDefs, settings.F011Defs()...) // F-011 T-02
	if err := sc.Register(riskDefs...); err != nil {
		return err
	}
	go registerDefs(ctx, pool, logger, "F-004", settings.F004Defs())
	go registerDefs(ctx, pool, logger, "F-005", settings.F005Defs())
	go registerDefs(ctx, pool, logger, "F-007", settings.F007Defs())
	go registerDefs(ctx, pool, logger, "F-008", settings.F008Defs())
	go registerDefs(ctx, pool, logger, "F-010", settings.F010Defs())
	go registerDefs(ctx, pool, logger, "F-011", settings.F011Defs())
	if err := sc.Refresh(ctx); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	for _, d := range riskDefs {
		if _, err := sc.Get(d.Key, ""); err != nil {
			return fmt.Errorf("settings: %s is not bound by the active profile: %w", d.Key, err)
		}
	}
	// F-008 (design §4): the tiers must make sense; refuse to start otherwise.
	if lim, err := acceptance.LimitsFrom(func(k string) (int, error) { return sc.Int(k, "") }); err != nil {
		return fmt.Errorf("settings: %w", err)
	} else if err := lim.Check(); err != nil {
		return err
	}
	go sc.Run(ctx, func(err error) { logger.Error("settings refresh", "error", err.Error()) })

	// F-010 T-09 (design §3.3, §3.6): reports, generated by every replica
	// under each requester's delegated read-only context.
	var enqueueReport func(context.Context, pgx.Tx, reports.GenerateArgs) error
	reportKinds := reports.Kinds()
	if reportStore != nil && os.Getenv("FAIR_REPORT_CONTEXT_KEY_FILE") != "" {
		key, err := reports.LoadContextKey(os.Getenv)
		if err != nil {
			return err
		}
		workers := 2
		if v := os.Getenv("FAIR_REPORT_WORKERS"); v != "" {
			if workers, err = strconv.Atoi(v); err != nil || workers < 1 || workers > 16 {
				return errors.New("FAIR_REPORT_WORKERS is 1 to 16")
			}
		}
		rw := &reports.Worker{DB: pool, Key: key, Store: reportStore, Kinds: reportKinds, Logger: logger,
			Marking: func() (string, error) { return sc.Enum(settings.KeyReportMarking, "") }}
		rc, err := reports.NewClient(pool, rw, workers, logger)
		if err != nil {
			return fmt.Errorf("river: %w", err)
		}
		if err := rc.Start(ctx); err != nil {
			return fmt.Errorf("river: %w", err)
		}
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = rc.Stop(sctx)
		}()
		enqueueReport = reports.Enqueuer(rc)
		logger.Info("reports", "workers", workers, "context_key", key.ID)
	} else {
		logger.Warn("reports are off: they need the report store (FAIR_REPORT_STORE_*) and the report context key (FAIR_REPORT_CONTEXT_KEY_FILE)")
	}

	// F-013 T-05: framework imports are River jobs (queue framework), one at
	// a time per replica.
	fw := &frameworkapi.Worker{DB: pool, Logger: logger}
	frc, err := frameworkapi.NewClient(pool, fw, logger)
	if err != nil {
		return fmt.Errorf("river: %w", err)
	}
	if err := frc.Start(ctx); err != nil {
		return fmt.Errorf("river: %w", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = frc.Stop(sctx)
	}()
	enqueueImport := frameworkapi.Enqueuer(frc)

	// One replica leads and runs the estimate jobs (F-004 design §6.7):
	// requests close at their due date, reminders go out before it.
	jobs := estimate.Jobs{DB: pool, ReminderLead: func() time.Duration {
		d, err := sc.Duration(settings.KeyEstimateReminderLead, "")
		if err != nil {
			return 48 * time.Hour // the default of every built-in profile
		}
		return d
	}, OnError: func(err error) { logger.Error("estimate jobs", "error", err.Error()) },
		Window: func() time.Duration {
			if d, err := sc.Duration(settings.KeyCalibrationWindow, ""); err == nil {
				return d
			}
			return 365 * 24 * time.Hour
		},
		MinAnswers: func() int {
			if n, err := sc.Int(settings.KeyCalibrationMinAnswers, ""); err == nil {
				return n
			}
			return 20
		},
		Retention: func() time.Duration {
			if d, err := sc.Duration(settings.KeyCalibrationRetention, ""); err == nil {
				return d
			}
			return 3 * 365 * 24 * time.Hour
		}}
	leader := auditsvc.Leader{Pool: pool, Key: estimate.RiskLeaderLockKey, OnChange: func(leading bool) {
		logger.Info("leader", "leading", leading, "replica", os.Getenv("POD_NAME"))
	}}
	// F-008 T-06 (design §3.2, §3.6): the acceptance job, beside the estimate jobs.
	acceptanceJob := acceptance.Job{DB: pool, OnError: func(err error) { logger.Error("acceptance job", "error", err.Error()) }}
	// F-009 T-12 (design §3.7): the register's stale and overdue notices.
	noticeJob := register.NoticeJob{DB: pool, OnError: func(err error) { logger.Error("register notices", "error", err.Error()) }}
	// F-010 T-13 (design §3.6): report files past report.retention_days.
	var purger *reports.Purger
	if reportStore != nil {
		purger = &reports.Purger{DB: pool, Store: reportStore, Retention: func() (int, error) { return sc.Int(settings.KeyReportRetention, "") },
			OnError: func(err error) { logger.Error("report retention", "error", err.Error()) }}
	}
	// F-010 T-15 (design §3.2): portfolio snapshots, taken and purged.
	snapshots := &reports.Snapshots{DB: pool, OnError: func(err error) { logger.Error("report snapshots", "error", err.Error()) },
		Settings: func() (int, int, error) {
			interval, err := sc.Int(settings.KeyReportSnapshotInterval, "")
			if err != nil {
				return 0, 0, err
			}
			retention, err := sc.Int(settings.KeyReportSnapshotRetention, "")
			return interval, retention, err
		}}
	// F-010 T-16 (design §3.7): due schedules become runs.
	var scheduleJob *reports.ScheduleJob
	if enqueueReport != nil {
		scheduleJob = &reports.ScheduleJob{DB: pool, Enqueue: enqueueReport, OnError: func(err error) { logger.Error("report schedules", "error", err.Error()) }}
	}
	go leader.Run(ctx, func(ctx context.Context) error {
		done := make(chan error, 5)
		go func() { done <- snapshots.Run(ctx) }()
		go func() {
			if scheduleJob == nil {
				done <- nil
				return
			}
			done <- scheduleJob.Run(ctx)
		}()
		go func() { done <- acceptanceJob.Run(ctx) }()
		go func() { done <- noticeJob.Run(ctx) }()
		go func() {
			if purger == nil {
				done <- nil
				return
			}
			done <- purger.Run(ctx)
		}()
		err := jobs.Run(ctx)
		for range 5 {
			if e := <-done; e != nil && !errors.Is(e, context.Canceled) {
				logger.Error("leader job", "error", e.Error()) // the estimate jobs' error decides the leader's
			}
		}
		return err
	}, func(err error) { logger.Error("leader", "error", err.Error()) })

	// F-005 T-11 (design §6.1): runs, worked by every replica.
	var enqueue func(context.Context, pgx.Tx, analysis.SimulateArgs) error
	var enqueueAggregate func(context.Context, pgx.Tx, analysis.AggregateArgs) error
	var engineClient enginev1.EngineClient
	if addr := os.Getenv("FAIR_ENGINE_ADDR"); addr != "" {
		conn, err := dialEngine(cfg.Env, addr, os.Getenv("FAIR_ENGINE_CLIENT_DIR"))
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		image := os.Getenv("FAIR_ENGINE_IMAGE_DIGEST")
		if image != "" && !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(image) {
			return errors.New("FAIR_ENGINE_IMAGE_DIGEST must be sha256:<64 hex>")
		}
		workers := 2
		if v := os.Getenv("FAIR_ANALYSIS_WORKERS"); v != "" {
			if workers, err = strconv.Atoi(v); err != nil || workers < 1 || workers > 32 {
				return errors.New("FAIR_ANALYSIS_WORKERS is 1 to 32")
			}
		}
		engineClient = enginev1.NewEngineClient(conn)
		w := &analysis.Worker{DB: pool, Engine: engineClient, ImageDigest: image, Logger: logger, ThresholdBP: func() int {
			if n, err := sc.Int(settings.KeySimulationConvergenceBP, ""); err == nil {
				return n
			}
			return 100 // the default of every built-in profile
		}}
		rc, err := analysis.NewClient(pool, w, &analysis.AggregateWorker{DB: pool, Engine: w.Engine, Logger: logger}, workers, logger)
		if err != nil {
			return fmt.Errorf("river: %w", err)
		}
		if err := rc.Start(ctx); err != nil {
			return fmt.Errorf("river: %w", err)
		}
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = rc.Stop(sctx)
		}()
		enqueue = analysis.Enqueuer(rc)
		enqueueAggregate = analysis.AggregateEnqueuer(rc)
		logger.Info("simulation engine", "addr", addr, "workers", workers)
	} else {
		logger.Warn("no simulation engine (FAIR_ENGINE_ADDR): run requests answer 503 engine_unavailable")
	}

	srv := server.New(server.Options{
		Addr:        cfg.ListenAddr,
		TLSCertFile: cfg.TLSCertFile,
		TLSKeyFile:  cfg.TLSKeyFile,
		Plaintext:   cfg.AllowPlaintext,
		Logger:      logger,
	})
	srv.UseInstallState(install.StateReader(pool), server.InstallStateTTL) // F-014 T-05 (D-OQ13)
	srv.AddReadinessCheck(server.ReadinessCheck{Name: "database", Check: func(ctx context.Context) error {
		return schemaReady(ctx, pool)
	}})
	// F-012 T-09 (AC-22): readiness covers the keys, object storage and the engine.
	srv.AddReadinessCheck(server.KeyFiles(os.Getenv, "FAIR_JWT_KEYS_DIR", "FAIR_REPORT_CONTEXT_KEY_FILE", "FAIR_REPORT_CONTEXT_KEY_ID_FILE", "FAIR_ENGINE_CLIENT_DIR"))
	if reportStore != nil {
		srv.AddReadinessCheck(server.Every(time.Minute, server.ReadinessCheck{Name: "report_store", Check: reportStore.CheckVersioned, Degraded: true}))
	}
	// F-014 T-21 (AC-27): the licence state, kept for install.LicenseTTL and
	// forgotten when install.license.changed arrives, so a new licence
	// applies without a restart (T-22's gate reads it). Reported, never
	// gating readiness.
	licenses := install.NewLicenseCache(install.LicenseStateReader(pool), install.LicenseTTL)
	// F-014 T-22 (AC-24, AC-26; design §3.9, D-OQ5): in the limited state the
	// gate refuses exactly license.GatedOperations (409 license_limited);
	// everything else continues. A state that cannot be read refuses nothing.
	srv.UseLicenseGate(licenses.State)
	srv.AddReadinessCheck(server.ReadinessCheck{Name: "license", Degraded: true, Check: func(ctx context.Context) error {
		_, err := licenses.State(ctx)
		return err
	}})
	if engineClient != nil {
		srv.AddReadinessCheck(server.Every(time.Minute, server.ReadinessCheck{Name: "engine", Degraded: true, Check: func(ctx context.Context) error {
			_, err := engineClient.Info(ctx, &enginev1.InfoRequest{})
			return err
		}}))
	}

	// The risk API (T-05): every replica serves it.
	if jwtKeys != nil {
		grants := authz.NewCache(authz.CacheOptions{Loader: authz.DBLoader(pool)})
		if url := os.Getenv("FAIR_NATS_URL"); url != "" {
			nc, err := natspub.Connect(ctx, natspub.Options{Env: cfg.Env, URL: url, CredsFile: os.Getenv("FAIR_NATS_CREDS_FILE"), CAFile: os.Getenv("FAIR_NATS_CA_FILE"), Name: "fair-risk"})
			if err != nil {
				return err
			}
			defer nc.Close()
			// F-014 T-18a (D-OQ13): an installation state change is seen at once.
			if _, err := nc.Subscribe(server.SubjectInstallState, func([]byte) { srv.ForgetInstallState() }); err != nil {
				return fmt.Errorf("nats: %w", err)
			}
			// F-014 T-21: a new licence or a licence state change is seen at once.
			if _, err := nc.Subscribe(install.SubjectLicenseChanged, func([]byte) { licenses.Forget() }); err != nil {
				return fmt.Errorf("nats: %w", err)
			}
			if _, err := nc.Subscribe(authz.SubjectScopeChanged, func(data []byte) {
				if err := grants.HandleScopeChanged(data); err != nil {
					logger.Warn("scope change event", "error", err.Error())
				}
			}); err != nil {
				return fmt.Errorf("nats: %w", err)
			}
		}
		api := &riskapi.API{DB: pool, Authz: grants, Audit: emitter, Reasons: sc}
		h := server.SecurityHeaders(api.Handler(jwtKeys, nil))
		for _, prefix := range riskapi.Prefixes {
			srv.Mux().Handle(prefix, h)
			srv.Mux().Handle(prefix+"/", h)
		}
		// The estimate API (F-004 design §5), on the same grants.
		eh := server.SecurityHeaders((&estimateapi.API{DB: pool, Authz: grants, Audit: emitter, Settings: sc}).Handler(jwtKeys, nil))
		for _, prefix := range estimateapi.Prefixes {
			srv.Mux().Handle(prefix, eh)
			srv.Mux().Handle(prefix+"/", eh)
		}
		// The analysis API (F-005 design §5).
		ah := server.SecurityHeaders((&analysisapi.API{DB: pool, Authz: grants, Enqueue: enqueue, EnqueueAggregate: enqueueAggregate,
			Settings: analysisapi.ClientSettings{C: sc}, Audit: emitter, Reasons: sc}).Handler(jwtKeys, nil))
		for _, prefix := range analysisapi.Prefixes {
			srv.Mux().Handle(prefix, ah)
			srv.Mux().Handle(prefix+"/", ah)
		}
		// The register API (F-007 design §6).
		regAPI := &registerapi.API{DB: pool, Authz: grants, Audit: emitter, EnqueueAggregate: enqueueAggregate}
		rh := server.SecurityHeaders(regAPI.Handler(jwtKeys, nil))
		for _, prefix := range registerapi.Prefixes {
			srv.Mux().Handle(prefix, rh)
			srv.Mux().Handle(prefix+"/", rh)
		}
		// The acceptance API (F-008 design §6).
		acch := server.SecurityHeaders((&acceptanceapi.API{DB: pool, Authz: grants, Settings: acceptanceLimits{sc}}).Handler(jwtKeys, nil))
		for _, prefix := range acceptanceapi.Prefixes {
			srv.Mux().Handle(prefix, acch)
			srv.Mux().Handle(prefix+"/", acch)
		}
		// The reports API (F-010 design §6).
		rapi := &reportapi.API{DB: pool, Authz: grants, Kinds: reportKinds, Enqueue: enqueueReport, Settings: sc}
		if reportStore != nil {
			rapi.Store = reportStore
		}
		reph := server.SecurityHeaders(rapi.Handler(jwtKeys, nil))
		for _, prefix := range reportapi.Prefixes {
			srv.Mux().Handle(prefix, reph)
			srv.Mux().Handle(prefix+"/", reph)
		}
		// The framework API (F-013 design §6).
		fwh := server.SecurityHeaders((&frameworkapi.API{DB: pool, Enqueue: enqueueImport, Audit: emitter, Reasons: sc}).Handler(jwtKeys, nil))
		for _, prefix := range frameworkapi.Prefixes {
			srv.Mux().Handle(prefix, fwh)
			srv.Mux().Handle(prefix+"/", fwh)
		}
		for _, pattern := range frameworkapi.Patterns {
			srv.Mux().Handle(pattern, fwh)
		}
		// The imports API (F-011 design §6.2).
		imph := server.SecurityHeaders((&importapi.API{DB: pool, Authz: grants, Risk: api, Register: regAPI}).Handler(jwtKeys, nil))
		for _, prefix := range importapi.Prefixes {
			srv.Mux().Handle(prefix, imph)
			srv.Mux().Handle(prefix+"/", imph)
		}
		for _, pattern := range importapi.Patterns {
			srv.Mux().Handle(pattern, imph)
		}
	} else {
		logger.Warn("the risk API is off: it needs the gateway's JWT keys (FAIR_JWT_KEYS_DIR)")
	}

	err = srv.Run(ctx, cfg.ShutdownTimeout)
	_ = emitter.Emit(context.Background(), audit.Event{Type: "service.stopped", Severity: audit.SeverityInfo, Actor: "system:risk"})
	return err
}

// dialEngine connects to the engine: through engine-gate with the pinned
// mTLS (internal/enginetls), or, outside production, straight to an
// engine's Unix socket.
func dialEngine(env, addr, clientDir string) (*grpc.ClientConn, error) {
	opts := append([]grpc.DialOption{grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16 << 20))}, telemetry.EngineClient()...) // F-012 T-09
	if strings.HasPrefix(addr, "unix://") {
		if env == "production" {
			return nil, errors.New("FAIR_ENGINE_ADDR: production reaches the engine through engine-gate (host:port), never a socket")
		}
		return grpc.NewClient(addr, append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	}
	if clientDir == "" {
		return nil, errors.New("FAIR_ENGINE_CLIENT_DIR is required with FAIR_ENGINE_ADDR")
	}
	tc, err := enginetls.ClientConfig(clientDir, time.Now)
	if err != nil {
		return nil, err
	}
	return grpc.NewClient("passthrough:///"+addr, append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tc)))...)
}

// schemaReady checks that the database is reachable, the risk schema is
// migrated, and the connection is app_rw, which never bypasses RLS and
// cannot write versions' bookkeeping columns itself (design §4.4).
func schemaReady(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var user string
	var usage, bypass, author bool
	err := pool.QueryRow(ctx, `SELECT current_user, has_schema_privilege('risk', 'USAGE'),
		(SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = current_user),
		has_column_privilege('risk.scenario_version', 'author', 'INSERT')`).Scan(&user, &usage, &bypass, &author)
	switch {
	case err != nil:
		return fmt.Errorf("database: %w", err)
	case user != dbRole:
		return fmt.Errorf("connected as %s, want %s", user, dbRole)
	case !usage:
		return errors.New("risk schema is not usable; run the migrations")
	case bypass:
		return errors.New("app_rw bypasses row-level security; the database roles are wrong (ADR-006)")
	case author:
		return errors.New("app_rw can set a version's author; the database grants are wrong (design §4.4)")
	}
	return nil
}

func connect(ctx context.Context, env string) (*pgxpool.Pool, error) {
	cc, err := dbconn.Config(env, dbRole, os.Getenv("FAIR_DB_PASSWORD_FILE"), "fair-risk")
	if err != nil {
		return nil, err
	}
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pc.ConnConfig = cc
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return pool, nil
}

// registerDefs registers a feature's setting definitions, retrying every
// 30 seconds until it succeeds (posture refuses before the install is
// seeded).
func registerDefs(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, feature string, defs []settings.Def) {
	for {
		err := settings.DBRegistrar{DB: pool}.Register(ctx, feature, version, defs)
		if err == nil {
			return
		}
		logger.Warn("registering settings", "feature", feature, "error", err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// auditSink is the service's own event emitter (F-001 T-37): the audit
// trail first, then the logs (F-002 T-06).
func auditSink(env string, db audit.Beginner) (audit.Emitter, error) {
	e, err := audit.FromEnv(env, "fair-risk", os.Getenv)
	if err != nil {
		return nil, err
	}
	return audit.WithTrail(e, audit.Trail{DB: db}), nil
}

// acceptanceLimits reads F-008's settings in force (acceptanceapi.Limits).
type acceptanceLimits struct{ sc *settings.Client }

func (l acceptanceLimits) Limits() (acceptance.Limits, error) {
	return acceptance.LimitsFrom(func(k string) (int, error) { return l.sc.Int(k, "") })
}
