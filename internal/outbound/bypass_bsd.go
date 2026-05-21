//go:build darwin || freebsd

package outbound

import (
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const ipBoundIF = 25

var bypassIfindex atomic.Int32

type bypassRouterFn func(netip.Addr) error

var bypassRouter atomic.Pointer[bypassRouterFn]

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
	bypassRouter.Store(nil)
}

func SetBypassRouter(f func(netip.Addr) error) {
	if f == nil {
		bypassRouter.Store(nil)
		return
	}
	ff := bypassRouterFn(f)
	bypassRouter.Store(&ff)
}

func ApplyBypassControl(d *net.Dialer) {
	d.Control = func(network, address string, c syscall.RawConn) error {
		idx := bypassIfindex.Load()
		if idx == 0 {
			return nil
		}
		if router := bypassRouter.Load(); router != nil {
			if host, _, err := net.SplitHostPort(address); err == nil {
				if addr, perr := netip.ParseAddr(host); perr == nil && addr.Is4() {
					_ = (*router)(addr)
				}
			}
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
