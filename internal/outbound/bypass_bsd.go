//go:build darwin || freebsd

package outbound

import (
	"net"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const ipBoundIF = 25

var bypassIfindex atomic.Int32

func SetBypassInterface(name string) {
	if name == "" {
		bypassIfindex.Store(0)
		return
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		bypassIfindex.Store(0)
		return
	}
	bypassIfindex.Store(int32(ifc.Index))
}

func ClearBypassInterface() {
	bypassIfindex.Store(0)
}

func ApplyBypassControl(d *net.Dialer) {
	d.Control = func(network, address string, c syscall.RawConn) error {
		idx := bypassIfindex.Load()
		if idx == 0 {
			return nil
		}
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipBoundIF, int(idx))
		}); err != nil {
			return err
		}
		return setErr
	}
}
