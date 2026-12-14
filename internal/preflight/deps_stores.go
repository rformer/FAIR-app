package preflight

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/rformer/fair-app/internal/objstore"
	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/checks"
)

// --- the object store: audit_store, report_store, worm_copy -----------------

// storeGate: a bundled store before install, or one without an endpoint.
func storeGate(c Check, in Input) (scanner.Result, bool, error) {
	if in.Deps == nil {
		return scanner.Result{}, true, errNoDeps
	}
	s := in.Deps.ObjectStore
	return bundledGate(c, in, s.Bundled, s.Endpoint != "", "store/bundled", "object store")
}

// storeFor is objstore's client for one bucket of the store (TLS 1.2+, the
// decisions' CA and credential files).
func storeFor(s ObjectStoreDependency, bucket string) (*objstore.Store, string, error) {
	_, addr, err := hostPort(s.Endpoint, map[string]string{"https": "443"})
	if err != nil {
		return nil, "", err
	}
	st, err := objstore.New(objstore.Config{Endpoint: addr, Bucket: bucket, Region: s.Region, AccessKeyFile: s.AccessKeyFile,
		SecretKeyFile: s.SecretKeyFile, CAFile: s.CAFile, Env: "production"})
	return st, addr, err
}

// bucketCheck runs a bucket check and classifies its outcome: nil (passed),
// or the finding's problem and whether the bucket is simply missing.
func bucketCheck(ctx context.Context, s ObjectStoreDependency, bucket string, check func(*objstore.Store, context.Context) error) (problem string, missing bool, err error) {
	st, _, err := storeFor(s, bucket)
	if err != nil {
		return "", false, err
	}
	switch err := check(st, ctx); {
	case err == nil:
		return "", false, nil
	case errors.Is(err, objstore.ErrNoBucket):
		return "the bucket does not exist", true, nil
	default:
		return storeProblem(err), false, nil
	}
}

// storeProblem names a store error without credentials (objstore and
// minio-go errors name the bucket, the status and the store's message).
func storeProblem(err error) string {
	var cv *tls.CertificateVerificationError
	if errors.As(err, &cv) {
		return "the certificate does not verify: " + cv.Err.Error()
	}
	return err.Error()
}

// bucketResult turns a bucket check into the result: a missing bucket the
// decisions let fairctl create is not assessed before install.
func bucketResult(c Check, in Input, bucket, problem string, missing bool, detail map[string]any) scanner.Result {
	var res scanner.Result
	subject := "bucket/" + bucket
	detail["bucket"] = bucket
	switch {
	case problem == "":
		res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
	case missing && in.installing() && in.Deps.ObjectStore.CreateBuckets:
		res.Findings = append(res.Findings, pending(c, subject, NotAssessedProvisioned, detail))
	default:
		detail["problems"] = []string{problem}
		res.Findings = append(res.Findings, finding(c, "high", subject, detail))
	}
	return res
}

// runAuditStore: the store's endpoint by tls_endpoints' probe and a
// verified connection, and the audit bucket by objstore.CheckBucket
// (versioning and Object Lock: records are locked in compliance mode one by
// one). Without Object Lock the finding is on the hard floor.
func runAuditStore(ctx context.Context, in Input) (scanner.Result, error) {
	c := auditStoreCheck
	res, done, err := storeGate(c, in)
	if done || err != nil {
		return res, err
	}
	s := in.Deps.ObjectStore
	host, addr, err := hostPort(s.Endpoint, map[string]string{"https": "443"})
	if err != nil {
		return res, err
	}
	probe := checks.ProbeTLS(ctx, checks.Config{Now: in.Now, Dial: in.Deps.dial}, addr, host)
	detail := map[string]any{"endpoint": addr}
	if probe.Version != "" {
		detail["negotiated"] = probe.Version + " " + probe.Suite
	}
	if len(probe.Problems) > 0 {
		detail["problems"] = probe.Problems
		res.Findings = append(res.Findings, finding(c, probe.Severity, "store/"+addr, detail))
	} else {
		res.Observations = append(res.Observations, observation(c, "store/"+addr, "verified", detail))
	}
	problem, missing, err := bucketCheck(ctx, s, s.AuditBucket, (*objstore.Store).CheckBucket)
	if err != nil {
		return res, err
	}
	bd := map[string]any{}
	if strings.Contains(problem, objstore.ErrNotWORM.Error()) {
		bd["object_lock"] = false
	}
	r := bucketResult(c, in, s.AuditBucket, problem, missing, bd)
	res.Findings, res.Observations = append(res.Findings, r.Findings...), append(res.Observations, r.Observations...)
	return res, nil
}

// runReportStore: the report bucket is versioned (objstore.CheckVersioned).
func runReportStore(ctx context.Context, in Input) (scanner.Result, error) {
	c := reportStoreCheck
	res, done, err := storeGate(c, in)
	if done || err != nil {
		return res, err
	}
	s := in.Deps.ObjectStore
	problem, missing, err := bucketCheck(ctx, s, s.ReportBucket, (*objstore.Store).CheckVersioned)
	if err != nil {
		return res, err
	}
	return bucketResult(c, in, s.ReportBucket, problem, missing, map[string]any{}), nil
}

// runWORMCopy: the write-once checkpoint copy (F-002-AC-10) is required in
// SaaS; where named, its bucket passes objstore.CheckBucket.
func runWORMCopy(ctx context.Context, in Input) (scanner.Result, error) {
	c := wormCopyCheck
	res, done, err := storeGate(c, in)
	if done || err != nil {
		return res, err
	}
	s := in.Deps.ObjectStore
	if s.WORMBucket == "" {
		if in.Mode == ModeSaaS {
			res.Findings = append(res.Findings, finding(c, "high", "bucket/worm", map[string]any{"configured": false,
				"problems": []string{"no WORM bucket: SaaS copies every checkpoint to write-once storage (F-002-AC-10)"}}))
		} else {
			res.Observations = append(res.Observations, observation(c, "bucket/worm", "verified", map[string]any{"configured": false, "required": false}))
		}
		return res, nil
	}
	problem, missing, err := bucketCheck(ctx, s, s.WORMBucket, (*objstore.Store).CheckBucket)
	if err != nil {
		return res, err
	}
	bd := map[string]any{"required": in.Mode == ModeSaaS}
	if strings.Contains(problem, objstore.ErrNotWORM.Error()) {
		bd["object_lock"] = false
	}
	return bucketResult(c, in, s.WORMBucket, problem, missing, bd), nil
}

// --- nats_tls ----------------------------------------------------------------

// natsInfo is what a NATS server says before anything else.
type natsInfo struct {
	TLSRequired  bool `json:"tls_required"`
	TLSAvailable bool `json:"tls_available"`
	JetStream    bool `json:"jetstream"`
}

// natsHello reads the server's INFO line; tlsFirst when the server sends
// nothing (handshake_first: it waits for the client's TLS hello).
func natsHello(ctx context.Context, d *Dependencies, addr string) (conn net.Conn, info natsInfo, tlsFirst bool, err error) {
	conn, err = d.dial(ctx, addr)
	if err != nil {
		return nil, info, false, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReaderSize(conn, 1).ReadString('\n')
	var ne net.Error
	if err != nil && errors.As(err, &ne) && ne.Timeout() && line == "" {
		_ = conn.Close()
		return nil, info, true, nil
	}
	if err != nil {
		_ = conn.Close()
		return nil, info, false, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "INFO ")
	if !ok || json.Unmarshal([]byte(rest), &info) != nil {
		_ = conn.Close()
		return nil, info, false, errors.New("not a NATS server (no INFO)")
	}
	return conn, info, false, nil
}

// runNATSTLS: the server requires TLS (its INFO line, or a TLS-first
// handshake); tls_endpoints' probe after the INFO line; a connection
// verified against the decisions' CA with the credentials file, asking
// JetStream for the account's information (read only).
func runNATSTLS(ctx context.Context, in Input) (scanner.Result, error) {
	c := natsTLSCheck
	if in.Deps == nil {
		return scanner.Result{}, errNoDeps
	}
	n := in.Deps.NATS
	res, done, err := bundledGate(c, in, n.Bundled, n.URL != "", "nats/bundled", "NATS")
	if done || err != nil {
		return res, err
	}
	host, addr, err := hostPort(n.URL, map[string]string{"tls": "4222", "nats": "4222"})
	if err != nil {
		return res, err
	}
	d := in.Deps
	var ps problems
	detail := map[string]any{"endpoint": addr}
	conn, info, tlsFirst, err := natsHello(ctx, d, addr)
	switch {
	case err != nil:
		ps.add("high", "unreachable: "+err.Error())
	case !tlsFirst && !info.TLSRequired && !info.TLSAvailable:
		_ = conn.Close()
		ps.add("high", "plaintext (not TLS)")
	default:
		if conn != nil {
			_ = conn.Close()
		}
		if !tlsFirst && !info.TLSRequired {
			ps.add("high", "accepts connections without TLS")
		}
		detail["handshake_first"] = tlsFirst
		probe := checks.ProbeTLS(ctx, checks.Config{Now: in.Now, Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			if tlsFirst {
				return d.dial(ctx, addr)
			}
			conn, _, _, err := natsHello(ctx, d, addr)
			if err == nil && conn == nil { // a read timeout: natsHello saw no INFO line this time
				err = errors.New("no INFO line from the server on a second connection")
			}
			return conn, err
		}}, addr, host)
		for _, p := range probe.Problems {
			ps.add(probe.Severity, p)
		}
		if probe.Version != "" {
			detail["negotiated"] = probe.Version + " " + probe.Suite
		}
		if !probe.NotAfter.IsZero() {
			detail["certificate_not_after"] = probe.NotAfter.UTC().Format(time.RFC3339)
		}
		if p := natsSession(ctx, d, host, addr, tlsFirst); p != "" {
			ps.add("high", p)
		}
	}
	subject := "nats/" + addr
	if len(ps.list) > 0 {
		sort.Strings(ps.list)
		detail["problems"] = ps.list
		res.Findings = append(res.Findings, finding(c, ps.severity, subject, detail))
	} else {
		res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
	}
	return res, nil
}

// natsSession connects with verification and asks JetStream for the
// account's information; it returns the problem ("" none).
func natsSession(ctx context.Context, d *Dependencies, host, addr string, tlsFirst bool) string {
	pool, err := caPool(d.NATS.CAFile)
	if err != nil {
		return "the NATS CA: " + err.Error()
	}
	opts := []nats.Option{nats.Name("fairctl-preflight"), nats.Timeout(10 * time.Second), nats.NoReconnect(),
		nats.Secure(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: host})}
	if tlsFirst {
		opts = append(opts, nats.TLSHandshakeFirst())
	}
	if d.NATS.CredentialsFile != "" {
		opts = append(opts, nats.UserCredentials(d.NATS.CredentialsFile))
	}
	if d.Dial != nil {
		opts = append(opts, nats.SetCustomDialer(dialerFunc(d.Dial)))
	}
	nc, err := nats.Connect("tls://"+addr, opts...)
	if err != nil {
		var cv *tls.CertificateVerificationError
		if errors.As(err, &cv) {
			return "the certificate does not verify: " + cv.Err.Error()
		}
		return "no verified TLS session: " + err.Error()
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return "JetStream: " + err.Error()
	}
	if _, err := js.AccountInfo(ctx); err != nil {
		if errors.Is(err, jetstream.ErrJetStreamNotEnabled) || errors.Is(err, jetstream.ErrJetStreamNotEnabledForAccount) {
			return "JetStream is not enabled"
		}
		return fmt.Sprintf("JetStream account information: %v", err)
	}
	return ""
}

// dialerFunc adapts Dependencies.Dial to nats.CustomDialer.
type dialerFunc func(ctx context.Context, addr string) (net.Conn, error)

func (f dialerFunc) Dial(_, address string) (net.Conn, error) {
	return f(context.Background(), address)
}
