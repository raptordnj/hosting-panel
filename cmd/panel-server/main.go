package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/config"
)

const (
	defaultServerListenAddr = ":8080"
	startupTimeout          = 30 * time.Second
	shutdownTimeout         = 15 * time.Second
)

type cliOptions struct {
	safeModeSet bool
	safeMode    bool
}

func parseCLIOptions(args []string) (cliOptions, error) {
	var opts cliOptions
	if len(args) == 0 {
		return opts, nil
	}
	fs := flag.NewFlagSet("panel-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	safeMode := fs.Bool("safe-mode", false, "boot core control plane while skipping non-essential addons")
	if err := fs.Parse(args); err != nil {
		return cliOptions{}, fmt.Errorf("panel-server: parse flags: %w", err)
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "safe-mode" {
			opts.safeModeSet = true
			opts.safeMode = *safeMode
		}
	})
	return opts, nil
}

func resolveListenAddr(cfg config.Config, getenv func(string) string) string {
	if strings.TrimSpace(getenv("PANEL_LISTEN_ADDR")) != "" {
		return strings.TrimSpace(cfg.ListenAddr)
	}
	if v := strings.TrimSpace(getenv("LISTEN_ADDR")); v != "" {
		return v
	}
	if strings.TrimSpace(cfg.ListenAddr) != "" {
		return strings.TrimSpace(cfg.ListenAddr)
	}
	return defaultServerListenAddr
}

func run(ctx context.Context, getenv func(string) string, logger *slog.Logger) error {
	return runWithArgs(ctx, nil, getenv, logger)
}

func runWithArgs(ctx context.Context, args []string, getenv func(string) string, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	cliOpts, err := parseCLIOptions(args)
	if err != nil {
		return err
	}

	var cfg config.Config
	if getenv == nil {
		getenv = os.Getenv
		cfg, err = config.Load()
	} else {
		cfg, err = config.LoadFromEnv(getenv)
	}
	if err != nil {
		return fmt.Errorf("panel-server: load config: %w", err)
	}

	if cliOpts.safeModeSet {
		cfg.SafeMode = cliOpts.safeMode
	}

	listenAddr := resolveListenAddr(cfg, getenv)
	cfg.ListenAddr = listenAddr

	startupCtx, cancelStartup := context.WithTimeout(ctx, startupTimeout)
	app, err := BuildApp(startupCtx, cfg)
	cancelStartup()
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = app.Close(context.Background())
		return fmt.Errorf("panel-server: listen %q: %w", listenAddr, err)
	}

	srv := &http.Server{
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // Disabled so SSE log streams and multi-minute runtime installs are not cut off
		IdleTimeout:       120 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		bound := ln.Addr().String()
		logger.Info(fmt.Sprintf("listening on %s", bound),
			"addr", bound,
			"instance_id", app.InstanceID(),
			"env", cfg.Environment,
			"safe_mode", cfg.SafeMode,
		)
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serveErrCh <- serveErr
			return
		}
		serveErrCh <- nil
	}()

	var (
		fatalErr     error
		serveStopped bool
	)
	select {
	case <-ctx.Done():
		logger.Info("panel-server shutting down", "instance_id", app.InstanceID())
	case serveErr := <-serveErrCh:
		fatalErr = serveErr
		serveStopped = true
	}

	app.MarkShuttingDown()

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()

	if !serveStopped {
		if shutdownErr := srv.Shutdown(shutdownCtx); shutdownErr != nil && !errors.Is(shutdownErr, http.ErrServerClosed) {
			logger.Warn("http server graceful shutdown failed; forcing close", "error", shutdownErr)
			_ = srv.Close()
		}
		fatalErr = <-serveErrCh
	}

	closeErr := app.Close(shutdownCtx)
	if fatalErr != nil {
		return fmt.Errorf("panel-server: http serve failed: %w", fatalErr)
	}
	if closeErr != nil {
		return fmt.Errorf("panel-server: close resources: %w", closeErr)
	}
	logger.Info("panel-server stopped cleanly", "instance_id", app.InstanceID())
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := runWithArgs(ctx, os.Args[1:], nil, logger); err != nil {
		logger.Error("panel-server exited with error", "error", err)
		os.Exit(1)
	}
}
