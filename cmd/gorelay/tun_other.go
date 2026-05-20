//go:build !linux && !darwin && !freebsd && !windows

package main

import (
	"errors"
	"net/netip"
)

func openTUN(name string, ip netip.Prefix) (tunDevice, restoreFn, error) {
	return nil, nil, errors.New("tunnel mode is not supported on this OS")
}
