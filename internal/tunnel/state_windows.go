//go:build windows

package tunnel

import (
	"log/slog"
	"net"
	"net/netip"
)

func performStateCleanup(state *tunnelState) {
	if state == nil {
		return
	}
	ifc, err := net.InterfaceByName(state.OrigIface)
	if err != nil {
		slog.Debug("cleanup: original interface gone, routes likely auto-removed",
			"iface", state.OrigIface, "err", err)
		return
	}
	origLuid, err := windowsConvertIndexToLuid(uint32(ifc.Index))
	if err != nil {
		slog.Warn("cleanup: convert ifindex to LUID failed", "err", err)
		return
	}

	for _, ipStr := range state.BypassIPs {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		if err := windowsDelRoute(origLuid, ip, 32); err != nil {
			slog.Debug("cleanup: bypass route delete failed",
				"ip", ip, "err", err)
		}
	}
}
