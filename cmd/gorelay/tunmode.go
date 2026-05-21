package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"
)

type tunDevice interface {
	File() *os.File
	MTU() int
	Name() string
	Close() error
}

type restoreFn func() error

type tunnelDispatch func(ctx context.Context, c net.Conn, host string, port int)

type tunnelFlowFn func(conn net.Conn, dstIP netip.Addr, port uint16)

var errTunnelNotImpl = errors.New("tunnel mode is not implemented yet on this build")

func runTunnel(ctx context.Context, cfg *Config, dispatch tunnelDispatch) error {
	prefix, err := netip.ParsePrefix(cfg.TunnelIP)
	if err != nil {
		return fmt.Errorf("invalid tunnel_ip %q: %w", cfg.TunnelIP, err)
	}

	tun, restore, err := openTUN(cfg.TunnelName, prefix)
	if err != nil {
		return err
	}
	defer func() {
		if rerr := restore(); rerr != nil {
			slog.Warn("tunnel restore failed", "err", rerr)
		}
	}()

	slog.Info("tunnel up", "iface", tun.Name(), "ip", prefix)

	onFlow := func(conn net.Conn, dstIP netip.Addr, port uint16) {
		defer conn.Close()

		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		conn.SetReadDeadline(time.Time{})

		if n == 0 {
			slog.Info("tunnel flow", "dst", dstIP, "port", port, "sniff", "no-data")
			return
		}

		host, proto, ok := sniffHostname(buf[:n])
		if !ok {
			slog.Info("tunnel flow", "dst", dstIP, "port", port, "sniff", "unknown")
			return
		}
		slog.Info("tunnel flow", "dst", dstIP, "port", port, "host", host, "proto", proto)
	}

	return runNetstack(ctx, tun.File(), tun.MTU(), onFlow)
}
