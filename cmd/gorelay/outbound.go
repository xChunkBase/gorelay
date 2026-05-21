package main

import (
	"net"
	"time"
)

func dialOutbound(network, address string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	applyBypassControl(d)
	return d.Dial(network, address)
}
