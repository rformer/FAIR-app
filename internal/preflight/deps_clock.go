package preflight

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/rformer/fair-app/internal/scanner"
)

// dependencyClocks adds clock_skew's database and object store sources
// (T-15): the brought PostgreSQL's clock_timestamp() and the brought object
// store's HTTP Date, each within bound of the installer's clock (round trip
// and the source's resolution allowed). A dependency that cannot be
// reached, or one the release creates and does not yet run, is skipped
// here: its own check reports it.
func dependencyClocks(ctx context.Context, in Input, bound time.Duration, now func() time.Time) scanner.Result {
	var res scanner.Result
	d := in.Deps
	if d == nil {
		return res
	}
	c := clockSkewCheck
	add := func(subject, what string, server, before, after time.Time, resolution time.Duration) {
		rtt := after.Sub(before)
		skew := server.Sub(before.Add(rtt / 2))
		tol := bound + rtt/2 + resolution
		detail := map[string]any{"skew_seconds": int64(skew.Round(time.Second) / time.Second), "max_clock_skew": bound.String()}
		if skew > tol || -skew > tol {
			detail["problem"] = "the " + what + "'s clock differs from the installer's by more than audit.max_clock_skew"
			res.Findings = append(res.Findings, finding(c, "high", subject, detail))
		} else {
			res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
		}
	}
	if p := d.Postgres; p.Host != "" && (!p.Bundled || !in.installing()) {
		if conn, err := pgConnect(ctx, d); err == nil {
			var t time.Time
			before := now()
			err := conn.QueryRow(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&t)
			after := now()
			_ = conn.Close(context.Background())
			if err == nil {
				add("clock/database", "database", t, before, after, 0)
			}
		}
	}
	if s := d.ObjectStore; s.Endpoint != "" && (!s.Bundled || !in.installing()) {
		if t, before, after, ok := httpDate(ctx, d, s.Endpoint, s.CAFile, now); ok {
			add("clock/object-store", "object store", t, before, after, time.Second)
		}
	}
	return res
}

// httpDate reads the Date of an unauthenticated GET of the endpoint's root
// over verified TLS 1.2+ (an S3 store answers it, typically 403, with its
// Date).
func httpDate(ctx context.Context, d *Dependencies, endpoint, caFile string, now func() time.Time) (t, before, after time.Time, ok bool) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" {
		return t, before, after, false
	}
	pool, err := caPool(caFile)
	if err != nil {
		return t, before, after, false
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	if d.Dial != nil {
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) { return d.Dial(ctx, addr) }
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, (&url.URL{Scheme: "https", Host: u.Host, Path: "/"}).String(), nil)
	if err != nil {
		return t, before, after, false
	}
	before = now()
	defer tr.CloseIdleConnections()
	resp, err := client.Do(req) // #nosec G704 -- the decisions' object store endpoint
	after = now()
	if err != nil {
		return t, before, after, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	t, err = http.ParseTime(resp.Header.Get("Date"))
	return t, before, after, err == nil
}
