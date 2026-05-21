//go:build linux

package tunnel

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"gorelay/internal/outbound"
)

const (
	linuxDefaultMTU  = 1500
	tunRouteMetric   = 1
)

type linuxIfReq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

type linuxTUN struct {
	file *os.File
	name string
	mtu  int
}

func (t *linuxTUN) ReadPacket(buf []byte) (int, error)  { return t.file.Read(buf) }
func (t *linuxTUN) WritePacket(buf []byte) (int, error) { return t.file.Write(buf) }
func (t *linuxTUN) MTU() int                            { return t.mtu }
func (t *linuxTUN) Name() string                        { return t.name }
func (t *linuxTUN) Close() error                        { return t.file.Close() }

func openTUN(name string, ip netip.Prefix, workingDir string) (tunDevice, restoreFn, error) {
	if name == "" {
		name = "gorelay0"
	}
	if len(name) >= unix.IFNAMSIZ {
		return nil, nil, fmt.Errorf("interface name too long: %q", name)
	}

	if err := recoverPriorTunnelRun(workingDir); err != nil {
		return nil, nil, err
	}

	origIface, origGateway, origIfindex, err := defaultRoute()
	if err != nil {
		return nil, nil, fmt.Errorf("snapshot default route: %w", err)
	}

	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	var req linuxIfReq
	copy(req.Name[:], name)
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI

	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(unix.TUNSETIFF),
		uintptr(unsafe.Pointer(&req)),
	); errno != 0 {
		f.Close()
		return nil, nil, fmt.Errorf("TUNSETIFF: %w", errno)
	}

	actualName := strings.TrimRight(string(req.Name[:]), "\x00")

	tunIfindex, err := ifIndexByName(actualName)
	if err != nil {
		f.Close()
		return nil, nil, err
	}

	nl, err := netlinkSocket()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	defer unix.Close(nl)

	if err := netlinkAddrAdd(nl, tunIfindex, ip, 1); err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("addr add %s on %s: %w", ip, actualName, err)
	}
	if err := netlinkLinkUp(nl, tunIfindex, 2); err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("link up %s: %w", actualName, err)
	}

	var installedBypass []netip.Addr
	seq := uint32(3)
	addBypass := func(targets []netip.Addr, label string) {
		for _, ip := range targets {
			if err := netlinkAddHostRoute(nl, ip, origIfindex, origGateway, seq); err != nil {
				slog.Warn("tunnel: bypass route failed",
					"ip", ip, "kind", label, "via", origIface, "err", err)
				seq++
				continue
			}
			installedBypass = append(installedBypass, ip)
			seq++
		}
	}

	dnsList, hostsList := collectBypassTargets(origGateway, origIface)
	addBypass(dnsList, "dns")
	addBypass(hostsList, "hosts")

	if err := netlinkAddDefaultRouteViaTUN(nl, tunIfindex, tunRouteMetric, seq); err != nil {
		for i, ip := range installedBypass {
			_ = netlinkDelHostRoute(nl, ip, origIfindex, uint32(1000+i))
		}
		f.Close()
		return nil, nil, fmt.Errorf("default route via %s: %w", actualName, err)
	}

	outbound.SetBypassInterface(origIface)

	persistTunnelInstalled(workingDir, actualName, origIface, ip,
		installedBypass, len(dnsList), len(hostsList))

	t := &linuxTUN{file: f, name: actualName, mtu: linuxDefaultMTU}
	restore := func() error {
		outbound.ClearBypassInterface()

		rnl, rerr := netlinkSocket()
		if rerr == nil {
			for i, ip := range installedBypass {
				if err := netlinkDelHostRoute(rnl, ip, origIfindex, uint32(2000+i)); err != nil {
					slog.Debug("tunnel: bypass route delete failed",
						"ip", ip, "err", err)
				}
			}
			unix.Close(rnl)
		}

		closeErr := f.Close()
		_ = deleteTunnelState(workingDir)
		return closeErr
	}
	return t, restore, nil
}
