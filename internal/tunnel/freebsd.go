//go:build freebsd

package tunnel

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"gorelay/internal/outbound"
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

	if err := recoverPriorTunnelRun(workingDir); err != nil {
		return nil, nil, err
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

	dnsList, hostsList := collectBypassTargets(origGateway, origIface)
	addBypass(dnsList, "dns")
	addBypass(hostsList, "hosts")

	if err := bsdAddDefaultRouteVia(ip.Addr(), seq); err != nil {
		for i, target := range installedBypass {
			_ = bsdDelHostRoute(target, 10000+i)
		}
		file.Close()
		return nil, nil, fmt.Errorf("default route via %s: %w", tunName, err)
	}

	outbound.SetBypassInterface(origIface)

	dynamic := newDynamicBypass(origGateway)
	outbound.SetBypassRouter(dynamic.Ensure)

	persistTunnelInstalled(workingDir, tunName, origIface, ip,
		installedBypass, len(dnsList), len(hostsList))

	t := &freebsdTUN{file: file, name: tunName, mtu: freebsdDefaultMTU}

	restore := func() error {
		outbound.ClearBypassInterface()
		dynamic.Cleanup()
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
