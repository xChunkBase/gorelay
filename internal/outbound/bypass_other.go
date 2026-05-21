//go:build !linux && !darwin && !freebsd && !windows

package outbound

import (
	"net"
	"net/netip"
)

func SetBypassInterface(name string)                  {}
func ClearBypassInterface()                           {}
func SetBypassRouter(f func(netip.Addr) error)        {}
func ApplyBypassControl(d *net.Dialer)                {}
