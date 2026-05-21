package tunnel

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
)

func recoverPriorTunnelRun(workingDir string) error {
	prev, err := readTunnelState(workingDir)
	if err != nil {
		slog.Warn("invalid tunnel state file, removing", "err", err)
		_ = deleteTunnelState(workingDir)
		return nil
	}
	if prev == nil {
		return nil
	}
	if processAlive(prev.PID) && prev.PID != os.Getpid() {
		return fmt.Errorf("another gorelay --tunnel is running (pid %d)", prev.PID)
	}
	slog.Info("recovering from previous crashed tunnel run",
		"prev_pid", prev.PID, "tun", prev.TUNName,
		"bypass_count", len(prev.BypassIPs))
	performStateCleanup(prev)
	_ = deleteTunnelState(workingDir)
	return nil
}

func collectBypassTargets(origGateway netip.Addr, origIface string) (dns, hosts []netip.Addr) {
	if !origGateway.IsValid() {
		slog.Warn("tunnel: original default route has no gateway, skipping bypass routes",
			"iface", origIface)
		return nil, nil
	}
	return dnsServers(origGateway), hostsFileIPs()
}

func persistTunnelInstalled(workingDir, tunName, origIface string, tunIP netip.Prefix,
	installedBypass []netip.Addr, dnsCount, hostsCount int) {
	bypassIPStrs := make([]string, 0, len(installedBypass))
	for _, target := range installedBypass {
		bypassIPStrs = append(bypassIPStrs, target.String())
	}
	if err := writeTunnelState(workingDir, tunnelState{
		PID:       os.Getpid(),
		TUNName:   tunName,
		OrigIface: origIface,
		BypassIPs: bypassIPStrs,
	}); err != nil {
		slog.Warn("write tunnel state", "err", err)
	}
	slog.Info("tunnel installed",
		"tun", tunName,
		"tun_ip", tunIP,
		"bypass_iface", origIface,
		"dns_routes", dnsCount,
		"hosts_routes", hostsCount)
}
