//go:build !linux && !darwin && !freebsd && !windows

package tunnel

import (
	"errors"
	"net/netip"
)

func openTUN(name string, ip netip.Prefix, workingDir string) (tunDevice, restoreFn, error) {
	return nil, nil, errors.New("tunnel mode is not supported on this OS")
}
