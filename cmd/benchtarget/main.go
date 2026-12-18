// Command benchtarget serves the deterministic, intentionally vulnerable
// benchmark target used by Obsidra's local benchmark campaign.
//
// It is a lab fixture: every seeded bug is deliberate. The default listener
// is loopback-only. Binding a non-loopback address requires the explicit
// -allow-non-loopback flag (the compose stack uses this inside a container
// network and publishes only 127.0.0.1 on the host).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"obsidra/bench"
)

const defaultTargetAddr = "127.0.0.1:18080"

// validateListenAddr refuses accidental exposure of the vulnerable target.
// Loopback literals and "localhost" are accepted by default; everything else
// needs explicit opt-in.
func validateListenAddr(addr string, allowNonLoopback bool) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("empty -addr")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	if allowNonLoopback {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing non-loopback -addr %q for the intentionally vulnerable benchmark target; use a loopback address or pass -allow-non-loopback inside an isolated container network", addr)
}

func serveTarget(ctx context.Context, ln net.Listener, stderr io.Writer) error {
	srv := &http.Server{
		Handler:           bench.NewBenchmarkTargetHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if stderr != nil {
		fmt.Fprintf(stderr, "[benchtarget] intentionally vulnerable benchmark fixture listening on http://%s (loopback-only by default)\n", ln.Addr())
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		if errors.Is(shutdownErr, http.ErrServerClosed) {
			shutdownErr = nil
		}
		if shutdownErr != nil {
			return fmt.Errorf("shutdown: %w", shutdownErr)
		}
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	}
}

func run(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("benchtarget", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", defaultTargetAddr, "listen address (loopback only unless -allow-non-loopback is set)")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "permit a non-loopback bind; the fixture is intentionally vulnerable, so only use this inside a private container network")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validateListenAddr(*addr, *allowNonLoopback); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	return serveTarget(ctx, ln, stderr)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "benchtarget:", err)
		os.Exit(1)
	}
}
