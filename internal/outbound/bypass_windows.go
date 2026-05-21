//go:build windows

package outbound

import (
	"math/bits"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/windows"
)

func SetBypassRouter(f func(netip.Addr) error) {}

const ipUnicastIF = 31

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
		bigEndian := bits.ReverseBytes32(uint32(idx))
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = windows.SetsockoptInt(
				windows.Handle(fd),
				windows.IPPROTO_IP,
				ipUnicastIF,
				int(bigEndian),
			)
		}); err != nil {
			return err
		}
		return setErr
	}
}
