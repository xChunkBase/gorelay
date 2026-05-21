//go:build windows

package main

import "net/netip"

func openTUN(name string, ip netip.Prefix, workingDir string) (tunDevice, restoreFn, error) {
	return nil, nil, errTunnelNotImpl
}
