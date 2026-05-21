package tunnel

import (
	"net/netip"
	"os"
	"strings"
)

func dnsServers(gateway netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{})

	addFromFile := func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "nameserver") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			a, err := netip.ParseAddr(fields[1])
			if err != nil || !a.Is4() || a.IsLoopback() {
				continue
			}
			seen[a] = struct{}{}
		}
	}

	addFromFile("/etc/resolv.conf")
	if len(seen) == 0 {
		addFromFile("/run/systemd/resolve/resolv.conf")
	}

	if gateway.IsValid() && gateway.Is4() && !gateway.IsLoopback() {
		seen[gateway] = struct{}{}
	}

	if a, err := netip.ParseAddr("1.1.1.1"); err == nil {
		seen[a] = struct{}{}
	}

	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	return out
}

func hostsFileIPs() []netip.Addr {
	data, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		a, err := netip.ParseAddr(fields[0])
		if err != nil || !a.Is4() || a.IsLoopback() {
			continue
		}
		seen[a] = struct{}{}
	}
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	return out
}
