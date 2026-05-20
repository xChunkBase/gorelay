//go:build freebsd

package main

import "net/netip"

func openTUN(name string, ip netip.Prefix) (tunDevice, restoreFn, error) {
	return nil, nil, errTunnelNotImpl
}
