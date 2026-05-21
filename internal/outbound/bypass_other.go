//go:build !linux && !darwin && !freebsd && !windows

package outbound

import "net"

func SetBypassInterface(name string)   {}
func ClearBypassInterface()            {}
func ApplyBypassControl(d *net.Dialer) {}
