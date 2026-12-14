package checks

import (
	"context"
	"net"
	"strings"
	"testing"
)

// TestProbeTLSFailedHandshake: an endpoint that ends the connection during
// the handshake, and a Dial that gives neither a connection nor an error
// (the NATS preamble when no INFO line came), are reported, never a panic
// (F-014 T-28: the upgrade preflight crashed on the second).
func TestProbeTLSFailedHandshake(t *testing.T) {
	ctx := context.Background()
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close() // ends the handshake at once
		}
	}()
	got := ProbeTLS(ctx, Config{}, l.Addr().String(), "localhost")
	if len(got.Problems) == 0 || !strings.Contains(got.Problems[0], "no TLS 1.2+ handshake") {
		t.Fatalf("closed during the handshake: %+v", got)
	}

	nilDial := Config{Dial: func(context.Context, string) (net.Conn, error) { return nil, nil }}
	got = ProbeTLS(ctx, nilDial, "127.0.0.1:1", "localhost")
	if len(got.Problems) != 1 || got.Problems[0] != "unreachable: no connection" {
		t.Fatalf("nil connection: %+v", got)
	}
}
