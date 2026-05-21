//go:build linux

package tunnel

import (
	"log/slog"
	"net/netip"

	"golang.org/x/sys/unix"
)

func performStateCleanup(state *tunnelState) {
	if state == nil {
		return
	}
	ifindex, err := ifIndexByName(state.OrigIface)
	if err != nil {
		slog.Debug("cleanup: original interface gone, routes likely auto-removed",
			"iface", state.OrigIface, "err", err)
		return
	}

	nl, err := netlinkSocket()
	if err != nil {
		slog.Warn("cleanup: netlink socket failed", "err", err)
		return
	}
	defer unix.Close(nl)

	for i, ipStr := range state.BypassIPs {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		if err := netlinkDelHostRoute(nl, ip, ifindex, uint32(4000+i)); err != nil {
			slog.Debug("cleanup: bypass route delete failed",
				"ip", ip, "err", err)
		}
	}
}
