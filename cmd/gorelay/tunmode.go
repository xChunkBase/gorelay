package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

type tunDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(buf []byte) (int, error)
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

	tun, restore, err := openTUN(cfg.TunnelName, prefix, cfg.WorkingDir)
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
		buf := make([]byte, 16384)
		n, _ := conn.Read(buf)
		conn.SetReadDeadline(time.Time{})

		host, proto, ok := "", "", false
		if n > 0 {
			host, proto, ok = sniffHostname(buf[:n])
		}
		if !ok {
			host = dstIP.String()
			if n == 0 {
				proto = "no-data"
			} else {
				proto = "raw"
			}
		}

		var downstream net.Conn = conn
		if n > 0 {
			downstream = &peekedConn{Conn: conn, peeked: buf[:n]}
		}

		slog.Info("tunnel flow", "dst", dstIP, "port", port, "host", host, "proto", proto)
		dispatch(ctx, downstream, host, int(port))
	}

	return runNetstack(ctx, tun, onFlow)
}
