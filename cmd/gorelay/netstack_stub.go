//go:build !linux

package main

import (
	"context"
	"os"
)

func runNetstack(ctx context.Context, file *os.File, mtu int, onFlow tunnelFlowFn) error {
	return errTunnelNotImpl
}
