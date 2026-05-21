//go:build darwin || freebsd

package tunnel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"gorelay/internal/route"
)

type dynamicBypass struct {
	mu      sync.Mutex
	routes  map[netip.Addr]struct{}
	gateway netip.Addr
	seq     atomic.Int32
}

func newDynamicBypass(gateway netip.Addr) *dynamicBypass {
	d := &dynamicBypass{
		routes:  map[netip.Addr]struct{}{},
		gateway: gateway,
	}
	d.seq.Store(100000)
	return d
}

func (d *dynamicBypass) Ensure(dst netip.Addr) error {
	if !dst.Is4() || !dst.IsValid() || dst.IsLoopback() || dst.IsMulticast() {
		return nil
	}
	d.mu.Lock()
	if _, ok := d.routes[dst]; ok {
		d.mu.Unlock()
		return nil
	}
	d.routes[dst] = struct{}{}
	d.mu.Unlock()
	return bsdAddHostRoute(dst, d.gateway, int(d.seq.Add(1)))
}

func (d *dynamicBypass) Cleanup() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for dst := range d.routes {
		_ = bsdDelHostRoute(dst, int(d.seq.Add(1)))
	}
	d.routes = nil
}

func bsdRouteSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return -1, fmt.Errorf("PF_ROUTE socket: %w", err)
	}
	return fd, nil
}

func defaultRoute() (iface string, gateway netip.Addr, ifindex int, err error) {
	rib, ferr := xroute.FetchRIB(unix.AF_INET, xroute.RIBTypeRoute, 0)
	if ferr != nil {
		return "", netip.Addr{}, 0, fmt.Errorf("FetchRIB: %w", ferr)
	}
	msgs, perr := xroute.ParseRIB(xroute.RIBTypeRoute, rib)
	if perr != nil {
		return "", netip.Addr{}, 0, fmt.Errorf("ParseRIB: %w", perr)
	}

	for _, m := range msgs {
		rm, ok := m.(*xroute.RouteMessage)
		if !ok {
			continue
		}
		if rm.Flags&unix.RTF_UP == 0 {
			continue
		}
		if rm.Flags&unix.RTF_GATEWAY == 0 {
			continue
		}
		dst, isDefault := addrFromRouteAddrs(rm.Addrs, unix.RTAX_DST)
		if !isDefault || dst != netip.IPv4Unspecified() {
			continue
		}
		gw, ok := addrFromRouteAddrs(rm.Addrs, unix.RTAX_GATEWAY)
		if !ok {
			continue
		}
		ifc, err := net.InterfaceByIndex(rm.Index)
		if err != nil {
			continue
		}
		if route.IsTunnelInterface(ifc.Name) {
			return "", netip.Addr{}, 0, fmt.Errorf(
				"default route is via tunnel interface %q (another VPN or tunnel — e.g. sing-box, WireGuard, OpenVPN, NordVPN — appears to be active). Stop it before starting gorelay --tunnel",
				ifc.Name)
		}
		return ifc.Name, gw, rm.Index, nil
	}

	return "", netip.Addr{}, 0, errors.New("no default route found in routing table")
}

func addrFromRouteAddrs(addrs []xroute.Addr, idx int) (netip.Addr, bool) {
	if idx >= len(addrs) || addrs[idx] == nil {
		return netip.Addr{}, false
	}
	switch a := addrs[idx].(type) {
	case *xroute.Inet4Addr:
		return netip.AddrFrom4(a.IP), true
	}
	return netip.Addr{}, false
}

func sendRouteMessage(msgType uint8, dst, gw netip.Addr, prefixBits int, ifindex int, seq int) error {
	flags := unix.RTF_UP | unix.RTF_STATIC
	if gw.IsValid() && gw != dst {
		flags |= unix.RTF_GATEWAY
	}
	if prefixBits == 32 {
		flags |= unix.RTF_HOST
	}
	dstAddr := &xroute.Inet4Addr{IP: dst.As4()}
	gwAddr := &xroute.Inet4Addr{IP: gw.As4()}
	maskAddr := &xroute.Inet4Addr{IP: prefixToMask4(prefixBits)}

	addrs := make([]xroute.Addr, unix.RTAX_NETMASK+1)
	addrs[unix.RTAX_DST] = dstAddr
	addrs[unix.RTAX_GATEWAY] = gwAddr
	addrs[unix.RTAX_NETMASK] = maskAddr

	m := &xroute.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    int(msgType),
		Flags:   flags,
		Index:   ifindex,
		Seq:     seq,
		ID:      uintptr(os.Getpid()),
		Addrs:   addrs,
	}

	data, err := m.Marshal()
	if err != nil {
		return fmt.Errorf("marshal route message: %w", err)
	}

	fd, err := bsdRouteSocket()
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	if _, err := unix.Write(fd, data); err != nil {
		return fmt.Errorf("PF_ROUTE write: %w", err)
	}
	return nil
}

var (
	splitLowHalf, _  = netip.ParseAddr("0.0.0.0")
	splitHighHalf, _ = netip.ParseAddr("128.0.0.0")
)

func bsdAddDefaultRouteVia(gateway netip.Addr, seq int) error {
	if err := sendRouteMessage(unix.RTM_ADD, splitLowHalf, gateway, 1, 0, seq); err != nil {
		return fmt.Errorf("0.0.0.0/1: %w", err)
	}
	if err := sendRouteMessage(unix.RTM_ADD, splitHighHalf, gateway, 1, 0, seq+1); err != nil {
		_ = sendRouteMessage(unix.RTM_DELETE, splitLowHalf, splitLowHalf, 1, 0, seq+100)
		return fmt.Errorf("128.0.0.0/1: %w", err)
	}
	return nil
}

func bsdAddHostRoute(dst, gateway netip.Addr, seq int) error {
	return sendRouteMessage(unix.RTM_ADD, dst, gateway, 32, 0, seq)
}

func bsdDelHostRoute(dst netip.Addr, seq int) error {
	return sendRouteMessage(unix.RTM_DELETE, dst, dst, 32, 0, seq)
}

func bsdDelDefaultRoute(seq int) error {
	err1 := sendRouteMessage(unix.RTM_DELETE, splitLowHalf, splitLowHalf, 1, 0, seq)
	err2 := sendRouteMessage(unix.RTM_DELETE, splitHighHalf, splitHighHalf, 1, 0, seq+1)
	if err1 != nil {
		return err1
	}
	return err2
}
