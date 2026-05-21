//go:build linux

package outbound

import (
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

var bypassInterface atomic.Pointer[string]

func SetBypassInterface(name string) {
	bypassInterface.Store(&name)
}

func ClearBypassInterface() {
	bypassInterface.Store(nil)
}

func SetBypassRouter(f func(netip.Addr) error) {}

func ApplyBypassControl(d *net.Dialer) {
	d.Control = func(network, address string, c syscall.RawConn) error {
		ptr := bypassInterface.Load()
		if ptr == nil || *ptr == "" {
			return nil
		}
		name := *ptr
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); err != nil {
			return err
		}
		return setErr
	}
}
