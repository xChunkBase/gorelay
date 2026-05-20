package main

import (
	"context"
	"errors"
	"net"
)

type tunDevice interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Name() string
	Close() error
}

type restoreFn func() error

type tunnelDispatch func(ctx context.Context, c net.Conn, host string, port int)

var errTunnelNotImpl = errors.New("tunnel mode is not implemented yet on this build")

func runTunnel(ctx context.Context, cfg *Config, dispatch tunnelDispatch) error {
	return errTunnelNotImpl
}
