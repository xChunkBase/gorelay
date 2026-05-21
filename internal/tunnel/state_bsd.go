//go:build darwin || freebsd

package tunnel

import (
	"log/slog"
	"net/netip"
)

func performStateCleanup(state *tunnelState) {
	if state == nil {
		return
	}
	for i, ipStr := range state.BypassIPs {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		if err := bsdDelHostRoute(ip, 5000+i); err != nil {
			slog.Debug("cleanup: bypass route delete failed",
				"ip", ip, "err", err)
		}
	}
}
