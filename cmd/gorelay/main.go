package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"gorelay/internal/ca"
	"gorelay/internal/config"
	"gorelay/internal/proxy"
	"gorelay/internal/relay"
)

func main() {
	cfg := config.Parse()

	setupLogger(cfg.LogLevel, cfg.LogFile)

	if len(cfg.ScriptIDs) == 0 || cfg.AuthKey == "" {
		fmt.Fprintln(os.Stderr, "auth-key and at least one script-id are required.")
		os.Exit(2)
	}
	if strings.Contains(cfg.AuthKey, "CHANGE_ME") {
		fmt.Fprintln(os.Stderr,
			"refuse to start with the placeholder auth key — pick a real secret.")
		os.Exit(2)
	}
	if (cfg.TCPTunnelHosts != "" || cfg.HTTPTunnelHosts != "" || cfg.BypassSS) &&
		cfg.WorkerURL == "" {
		fmt.Fprintln(os.Stderr,
			"--tcp-tunnel-hosts, --http-tunnel-hosts, and --bypass-ss all require --worker-url.")
		os.Exit(2)
	}
	if cfg.RelayHosts != "" && !cfg.Passthrough {
		fmt.Fprintln(os.Stderr,
			"--relay-tunnel-hosts only takes effect with --passthrough (without it, every unmatched host already goes through the relay).")
		os.Exit(2)
	}

	if cfg.BypassSS {
		if cfg.HTTPTunnelHosts == "" {
			cfg.HTTPTunnelHosts = "youtube.com"
		} else {
			cfg.HTTPTunnelHosts = "youtube.com," + cfg.HTTPTunnelHosts
		}
	}

	if err := os.MkdirAll(cfg.WorkingDir, 0o755); err != nil {
		slog.Error("create working dir", "dir", cfg.WorkingDir, "err", err)
		os.Exit(1)
	}

	caDir := filepath.Join(cfg.WorkingDir, "ca")
	authority, err := ca.LoadOrCreate(caDir)
	if err != nil {
		slog.Error("CA setup failed", "err", err)
		os.Exit(1)
	}
	slog.Info("CA ready", "dir", caDir, "fingerprint", authority.Fingerprint())

	relayClient := relay.New(cfg)
	defer relayClient.Close()

	srv := proxy.New(cfg, authority, relayClient)

	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Run(ctx); err != nil {
		slog.Error("proxy stopped", "err", err)
		os.Exit(1)
	}
}

func setupLogger(level, logFile string) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	var w io.Writer = os.Stderr
	if logFile != "" {
		if dir := filepath.Dir(logFile); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "log-file %q: %v (using stderr)\n", logFile, err)
		} else {
			w = f
		}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w,
		&slog.HandlerOptions{Level: lvl})))
}
