package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// F-014 T-18b (design §3.7, D-OQ6): the probe pods' entry points. connect
// exits 0 when it reaches the address, 1 when it cannot; serve accepts
// until stopped; neither is a listed command.
func TestNetprobe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	done := make(chan error, 1)
	go func() { done <- serveProbe(ctx, addr) }()
	var r result
	for i := 0; i < 50; i++ {
		if r = fairctl(t, nil, "netprobe", "connect", "-timeout", "1s", addr); r.code == exitOK {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r.code != exitOK || r.stdout != "reached\n" {
		t.Fatalf("connect: %d %q %q", r.code, r.stdout, r.stderr)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r := fairctl(t, nil, "netprobe", "connect", "-timeout", "300ms", addr); r.code != exitRefused || r.stdout != "not reached\n" {
		t.Fatalf("closed: %d %q", r.code, r.stdout)
	}
	for _, args := range [][]string{{"netprobe"}, {"netprobe", "connect"}, {"netprobe", "connect", "nohost"}, {"netprobe", "serve", "-port", "0"}, {"netprobe", "dance"}} {
		if r := fairctl(t, nil, args...); r.code != exitUsage {
			t.Errorf("%v: %d", args, r.code)
		}
	}
	if r := fairctl(t, nil, "help"); strings.Contains(r.stdout, "netprobe") {
		t.Error("netprobe is listed")
	}
}
