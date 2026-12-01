package main

import (
	"context"
	"flag"
	"io"
	"net"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// netprobeCommand is the network probe's in-pod entry points (F-014
// T-18b; design §3.7, D-OQ6): internal/preflight's probe pair runs the
// release's fairctl image with `netprobe serve` (the server) and
// `netprobe connect ADDR` (each client: exit 0 when it connects, 1 when it
// cannot). Not an administrator's command: it is in no usage line. The
// probe carries no data: the server accepts and closes connections.
const netprobeCommand = "netprobe"

func netprobe(e *env, args []string) int {
	if len(args) == 0 {
		say(e.stderr, "usage: fairctl netprobe serve [-port N] | connect [-timeout D] HOST:PORT\n")
		return exitUsage
	}
	fs := flag.NewFlagSet("netprobe "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	switch args[0] {
	case "serve":
		port := fs.Int("port", 8443, "the port to listen on")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *port < 1 || *port > 65535 {
			say(e.stderr, "usage: fairctl netprobe serve [-port N]\n")
			return exitUsage
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		if err := serveProbe(ctx, ":"+strconv.Itoa(*port)); err != nil {
			say(e.stderr, "fairctl netprobe serve: %v\n", err)
			return exitRefused
		}
		return exitOK
	case "connect":
		timeout := fs.Duration("timeout", 5*time.Second, "how long to try")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 || *timeout <= 0 || *timeout > time.Minute {
			say(e.stderr, "usage: fairctl netprobe connect [-timeout D] HOST:PORT\n")
			return exitUsage
		}
		if _, _, err := net.SplitHostPort(fs.Arg(0)); err != nil {
			say(e.stderr, "fairctl netprobe connect: %v\n", err)
			return exitUsage
		}
		c, err := (&net.Dialer{Timeout: *timeout}).DialContext(context.Background(), "tcp", fs.Arg(0)) // #nosec G704 -- the probe's own target, inside the probe pod
		if err != nil {
			say(e.stdout, "not reached\n")
			return exitRefused
		}
		_ = c.Close()
		say(e.stdout, "reached\n")
		return exitOK
	}
	say(e.stderr, "usage: fairctl netprobe serve [-port N] | connect [-timeout D] HOST:PORT\n")
	return exitUsage
}

// serveProbe accepts and closes connections until ctx ends.
func serveProbe(ctx context.Context, addr string) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		_ = c.Close()
	}
}
