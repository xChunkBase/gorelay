package outbound

import (
	"net"
	"time"
)

func Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	ApplyBypassControl(d)
	return d.Dial(network, address)
}
