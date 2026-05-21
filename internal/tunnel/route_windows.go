//go:build windows

package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"gorelay/internal/route"
)

func defaultRoute() (iface string, gateway netip.Addr, ifindex int, err error) {
	var table *windows.MibIpForwardTable2
	if errcode := windows.GetIpForwardTable2(windows.AF_INET, &table); errcode != nil {
		return "", netip.Addr{}, 0, fmt.Errorf("GetIpForwardTable2: %w", errcode)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	var bestName string
	var bestGateway netip.Addr
	var bestIndex int
	var bestMetric uint32
	found := false

	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	for i := range rows {
		row := &rows[i]
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		dstRaw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
		if dstRaw.Family != windows.AF_INET {
			continue
		}
		if dstRaw.Addr != [4]byte{0, 0, 0, 0} {
			continue
		}

		gwRaw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		if gwRaw.Family != windows.AF_INET {
			continue
		}
		gw := netip.AddrFrom4(gwRaw.Addr)
		if !gw.IsValid() || gw.IsUnspecified() {
			continue
		}

		if found && row.Metric >= bestMetric {
			continue
		}

		idx, err := windowsConvertLuidToIndex(row.InterfaceLuid)
		if err != nil {
			continue
		}
		ifc, err := net.InterfaceByIndex(int(idx))
		if err != nil {
			continue
		}

		bestName = ifc.Name
		bestGateway = gw
		bestIndex = int(idx)
		bestMetric = row.Metric
		found = true
	}

	if !found {
		return "", netip.Addr{}, 0, fmt.Errorf("no default route found in routing table")
	}
	if route.IsTunnelInterface(bestName) {
		return "", netip.Addr{}, 0, fmt.Errorf(
			"default route is via tunnel interface %q (another VPN or tunnel — e.g. WireGuard, OpenVPN — appears to be active). Stop it before starting gorelay --tunnel",
			bestName)
	}
	return bestName, bestGateway, bestIndex, nil
}
