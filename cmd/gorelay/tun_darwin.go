//go:build darwin

package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinDefaultMTU = 1500
	sysprotoControl  = 2
	utunOptIfname    = 2
)

type sockaddrIn4 struct {
	Len    uint8
	Family uint8
	Port   [2]byte
	Addr   [4]byte
	Zero   [8]byte
}

type inAliasReq struct {
	Name [unix.IFNAMSIZ]byte
	Addr sockaddrIn4
	Dst  sockaddrIn4
	Mask sockaddrIn4
}

type darwinTUN struct {
	fd        int
	name      string
	mtu       int
	closeOnce sync.Once
}

func (t *darwinTUN) MTU() int     { return t.mtu }
func (t *darwinTUN) Name() string { return t.name }
func (t *darwinTUN) Close() error {
	var err error
	t.closeOnce.Do(func() {
		err = unix.Close(t.fd)
	})
	return err
}

func (t *darwinTUN) ReadPacket(buf []byte) (int, error) {
	scratch := make([]byte, 4+len(buf))
	n, err := unix.Read(t.fd, scratch)
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, nil
	}
	copied := copy(buf, scratch[4:n])
	return copied, nil
}

func (t *darwinTUN) WritePacket(buf []byte) (int, error) {
	if len(buf) < 1 {
		return 0, nil
	}
	var af [4]byte
	switch buf[0] >> 4 {
	case 4:
		af[3] = unix.AF_INET
	case 6:
		af[3] = unix.AF_INET6
	default:
		return len(buf), nil
	}
	n, err := unix.Writev(t.fd, [][]byte{af[:], buf})
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, nil
	}
	return n - 4, nil
}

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

	utunFD, utunName, err := openUtun(name)
	if err != nil {
		return nil, nil, err
	}

	if err := assignUtunAddr(utunName, ip); err != nil {
		unix.Close(utunFD)
		return nil, nil, fmt.Errorf("assign IP %s on %s: %w", ip, utunName, err)
	}

	var installedBypass []netip.Addr
	seq := 1
	addBypass := func(targets []netip.Addr, label string) {
		for _, target := range targets {
			if err := darwinAddHostRoute(target, origGateway, seq); err != nil {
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

	if err := darwinAddDefaultRouteVia(ip.Addr(), seq); err != nil {
		for i, target := range installedBypass {
			_ = darwinDelHostRoute(target, 10000+i)
		}
		unix.Close(utunFD)
		return nil, nil, fmt.Errorf("default route via %s: %w", utunName, err)
	}

	setBypassInterface(origIface)

	bypassIPStrs := make([]string, 0, len(installedBypass))
	for _, target := range installedBypass {
		bypassIPStrs = append(bypassIPStrs, target.String())
	}
	if err := writeTunnelState(workingDir, tunnelState{
		PID:       os.Getpid(),
		TUNName:   utunName,
		OrigIface: origIface,
		BypassIPs: bypassIPStrs,
	}); err != nil {
		slog.Warn("write tunnel state", "err", err)
	}

	slog.Info("tunnel installed",
		"tun", utunName,
		"tun_ip", ip,
		"bypass_iface", origIface,
		"dns_routes", len(dnsList),
		"hosts_routes", len(hostsList))

	t := &darwinTUN{
		fd:   utunFD,
		name: utunName,
		mtu:  darwinDefaultMTU,
	}

	restore := func() error {
		clearBypassInterface()
		for i, target := range installedBypass {
			_ = darwinDelHostRoute(target, 20000+i)
		}
		_ = darwinDelDefaultRoute(30000)
		err := t.Close()
		_ = deleteTunnelState(workingDir)
		return err
	}
	return t, restore, nil
}

func openUtun(requestedName string) (int, string, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return -1, "", fmt.Errorf("PF_SYSTEM socket: %w", err)
	}

	var ci struct {
		ID   uint32
		Name [96]byte
	}
	copy(ci.Name[:], "com.apple.net.utun_control")

	if _, _, errno := unix.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.CTLIOCGINFO),
		uintptr(unsafe.Pointer(&ci)),
	); errno != 0 {
		unix.Close(fd)
		return -1, "", fmt.Errorf("CTLIOCGINFO: %w", errno)
	}

	unit := uint32(0)
	if requestedName != "" {
		var n uint32
		if _, perr := fmt.Sscanf(requestedName, "utun%d", &n); perr == nil {
			unit = n + 1
		}
	}

	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: ci.ID, Unit: unit}); err != nil {
		unix.Close(fd)
		return -1, "", fmt.Errorf("connect utun: %w", err)
	}

	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		unix.Close(fd)
		return -1, "", fmt.Errorf("UTUN_OPT_IFNAME: %w", err)
	}
	return fd, name, nil
}

func assignUtunAddr(name string, ip netip.Prefix) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("AF_INET socket: %w", err)
	}
	defer unix.Close(s)

	addr4 := ip.Addr().As4()
	mask := prefixToMask4(ip.Bits())

	var req inAliasReq
	copy(req.Name[:], name)

	req.Addr.Len = uint8(unsafe.Sizeof(req.Addr))
	req.Addr.Family = unix.AF_INET
	req.Addr.Addr = addr4

	req.Dst.Len = uint8(unsafe.Sizeof(req.Dst))
	req.Dst.Family = unix.AF_INET
	req.Dst.Addr = addr4

	req.Mask.Len = uint8(unsafe.Sizeof(req.Mask))
	req.Mask.Family = unix.AF_INET
	req.Mask.Addr = mask

	if _, _, errno := unix.Syscall(
		syscall.SYS_IOCTL,
		uintptr(s),
		uintptr(unix.SIOCAIFADDR),
		uintptr(unsafe.Pointer(&req)),
	); errno != 0 {
		return fmt.Errorf("SIOCAIFADDR: %w", errno)
	}
	return nil
}

func prefixToMask4(bits int) [4]byte {
	var m uint32
	if bits > 0 && bits <= 32 {
		m = ^uint32(0) << (32 - bits)
	}
	var out [4]byte
	out[0] = byte(m >> 24)
	out[1] = byte(m >> 16)
	out[2] = byte(m >> 8)
	out[3] = byte(m)
	return out
}
