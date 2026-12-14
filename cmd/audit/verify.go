package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/config"
	"github.com/rformer/fair-app/internal/objstore"
)

// F-014 T-26 (AC-38; design §3.11): `audit verify -once -full`, the
// Verifier's full run as a one-shot command (the restore's verification
// runs it as a Job from the audit Deployment's pod template, so it reads
// the same environment: the database as app_audit, the audit store's
// archives, the write-once copies). It prints one JSON line and exits 0
// when the trail verifies, 1 when it does not, 2 when the run cannot
// finish (a store unreachable, an archive missing a store).

// VerifyOutput is the command's line.
type VerifyOutput struct {
	OK            bool   `json:"ok"`
	Finished      bool   `json:"finished"`
	Kind          string `json:"kind"`
	ToSeq         uint64 `json:"to_seq"`
	ToSegment     uint64 `json:"to_segment"`
	FailedSeq     uint64 `json:"failed_seq,omitempty"`
	FailedSegment uint64 `json:"failed_segment,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

func verifyCmd(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	once := fs.Bool("once", false, "run once and exit (required)")
	full := fs.Bool("full", false, "the full verification: every record, archive and write-once copy (required)")
	if err := fs.Parse(args); err != nil || !*once || !*full || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: audit verify -once -full")
		return 2
	}
	out, err := verifyOnce()
	if err != nil {
		out = VerifyOutput{Kind: auditsvc.KindFull, Reason: err.Error()}
	}
	b, _ := json.Marshal(out)
	_, _ = fmt.Fprintln(stdout, string(b))
	switch {
	case err != nil:
		return 2
	case !out.OK:
		return 1
	}
	return 0
}

func verifyOnce() (VerifyOutput, error) {
	cfg, err := config.Load("audit")
	if err != nil {
		return VerifyOutput{}, fmt.Errorf("configuration: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pool, err := connect(ctx, cfg.Env)
	if err != nil {
		return VerifyOutput{}, err
	}
	defer pool.Close()
	v := auditsvc.Verifier{DB: pool}
	if os.Getenv("FAIR_AUDIT_WORM_BUCKET") != "" {
		s, err := objstore.New(objstore.FromEnv("FAIR_AUDIT_WORM", cfg.Env, os.Getenv))
		if err != nil {
			return VerifyOutput{}, fmt.Errorf("FAIR_AUDIT_WORM: %w", err)
		}
		v.WORM = s
	}
	if os.Getenv("FAIR_AUDIT_STORE_BUCKET") != "" {
		s, err := objstore.New(objstore.FromEnv("FAIR_AUDIT_STORE", cfg.Env, os.Getenv))
		if err != nil {
			return VerifyOutput{}, fmt.Errorf("FAIR_AUDIT_STORE: %w", err)
		}
		v.Archive = s
	}
	emitter, err := auditSink(cfg.Env, pool)
	if err != nil {
		return VerifyOutput{}, err
	}
	v.Audit = emitter
	res, err := v.Full(ctx)
	if err != nil {
		return VerifyOutput{}, err
	}
	if res.Kind == "" {
		return VerifyOutput{}, errors.New("the verification did not run")
	}
	return VerifyOutput{OK: res.OK, Finished: true, Kind: res.Kind, ToSeq: res.ToSeq, ToSegment: res.ToSegment, FailedSeq: res.FailedSeq,
		FailedSegment: res.FailedSegment, Reason: res.Reason}, nil
}
