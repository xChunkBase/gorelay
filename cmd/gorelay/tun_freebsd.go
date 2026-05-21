//go:build freebsd

package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	freebsdDefaultMTU = 1500
	freebsdTUNSIFHEAD = 0x80047460
)

type freebsdTUN struct {
	file *os.File
	name string
	mtu  int
}

func (t *freebsdTUN) ReadPacket(buf []byte) (int, error)  { return t.file.Read(buf) }
func (t *freebsdTUN) WritePacket(buf []byte) (int, error) { return t.file.Write(buf) }
func (t *freebsdTUN) MTU() int                            { return t.mtu }
func (t *freebsdTUN) Name() string                        { return t.name }
func (t *freebsdTUN) Close() error                        { return t.file.Close() }

func openTUN(name string, ip netip.Prefix, workingDir string) (tunDevice, restoreFn, error) {
	if !ip.Addr().Is4() {
		return nil, nil, fmt.Errorf("only IPv4 prefixes supported, got %s", ip)
	}

	if prev, err := readTunnelState(workingDir); err != nil {
		slog.Warn("invalid tunnel state file, removing", "err", err)
		_ = deleteTunnelState(workingDir)
	} else if prev != nil {
		if processAlive(prev.PID) && prev.PID != os.Getpid() {
			return nil, nil, fmt.Errorf("another gorelay --tunnel is running (pid %d)", prev.PID)
		}
		slog.Info("recovering from previous crashed tunnel run",
			"prev_pid", prev.PID, "tun", prev.TUNName,
			"bypass_count", len(prev.BypassIPs))
		performStateCleanup(prev)
		_ = deleteTunnelState(workingDir)
	}

	origIface, origGateway, _, err := defaultRoute()
	if err != nil {
		return nil, nil, fmt.Errorf("snapshot default route: %w", err)
	}

	file, tunName, err := openFreebsdTUN(name)
	if err != nil {
		return nil, nil, err
	}

	headFlag := int32(0)
	if _, _, errno := unix.Syscall(
		syscall.SYS_IOCTL,
		file.Fd(),
		uintptr(freebsdTUNSIFHEAD),
		uintptr(unsafe.Pointer(&headFlag)),
	); errno != 0 {
		file.Close()
		return nil, nil, fmt.Errorf("TUNSIFHEAD: %w", errno)
	}

	if err := assignInterfaceAddr(tunName, ip); err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("assign IP %s on %s: %w", ip, tunName, err)
	}

	var installedBypass []netip.Addr
	seq := 1
	addBypass := func(targets []netip.Addr, label string) {
		for _, target := range targets {
			if err := bsdAddHostRoute(target, origGateway, seq); err != nil {
				slog.Warn("tunnel: bypass route failed",
					"ip", target, "kind", label, "via", origIface, "err", err)
				seq++
				continue
			}
			installedBypass = append(installedBypass, target)
			seq++
		}
	}

	var dnsList, hostsList []netip.Addr
	if origGateway.IsValid() {
		dnsList = dnsServers(origGateway)
		hostsList = hostsFileIPs()
		addBypass(dnsList, "dns")
		addBypass(hostsList, "hosts")
	} else {
		slog.Warn("tunnel: original default route has no gateway, skipping bypass routes",
			"iface", origIface)
	}

	if err := bsdAddDefaultRouteVia(ip.Addr(), seq); err != nil {
		for i, target := range installedBypass {
			_ = bsdDelHostRoute(target, 10000+i)
		}
		file.Close()
		return nil, nil, fmt.Errorf("default route via %s: %w", tunName, err)
	}

	setBypassInterface(origIface)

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
		"tun_ip", ip,
		"bypass_iface", origIface,
		"dns_routes", len(dnsList),
		"hosts_routes", len(hostsList))

	t := &freebsdTUN{file: file, name: tunName, mtu: freebsdDefaultMTU}

	restore := func() error {
		clearBypassInterface()
		for i, target := range installedBypass {
			_ = bsdDelHostRoute(target, 20000+i)
		}
		_ = bsdDelDefaultRoute(30000)
		err := t.Close()
		_ = deleteTunnelState(workingDir)
		return err
	}
	return t, restore, nil
}

func openFreebsdTUN(requestedName string) (*os.File, string, error) {
	if requestedName != "" {
		path := "/dev/" + requestedName
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return nil, "", fmt.Errorf("open %s: %w", path, err)
		}
		return f, requestedName, nil
	}
	for n := 0; n < 256; n++ {
		path := fmt.Sprintf("/dev/tun%d", n)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			return f, fmt.Sprintf("tun%d", n), nil
		}
	}
	return nil, "", fmt.Errorf("no free /dev/tunN device available")
}
