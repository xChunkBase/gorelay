//go:build windows

package tunnel

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"gorelay/internal/outbound"
)

const windowsDefaultMTU = 1500

type windowsTUN struct {
	adapter   *wintunAdapter
	session   *wintunSession
	name      string
	mtu       int
	closeOnce sync.Once
}

func (t *windowsTUN) MTU() int     { return t.mtu }
func (t *windowsTUN) Name() string { return t.name }
func (t *windowsTUN) Close() error {
	t.closeOnce.Do(func() {
		t.session.End()
		t.adapter.Close()
	})
	return nil
}

func (t *windowsTUN) ReadPacket(buf []byte) (int, error) {
	for {
		pkt, ptr, lastErr := t.session.ReceivePacket()
		if pkt != nil {
			n := copy(buf, pkt)
			t.session.ReleaseReceivePacket(ptr)
			return n, nil
		}
		if errno, ok := lastErr.(syscall.Errno); ok && errno == windows.ERROR_HANDLE_EOF {
			return 0, fmt.Errorf("wintun session closed")
		}
		if _, werr := windows.WaitForSingleObject(t.session.waitEvent, windows.INFINITE); werr != nil {
			return 0, werr
		}
	}
}

func (t *windowsTUN) WritePacket(buf []byte) (int, error) {
	_, ptr, err := t.session.AllocateSendPacket(uint32(len(buf)))
	if err != nil {
		return 0, err
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(ptr)), len(buf))
	copy(dst, buf)
	t.session.SendPacket(ptr)
	return len(buf), nil
}

func openTUN(name string, ip netip.Prefix, workingDir string) (tunDevice, restoreFn, error) {
	if !ip.Addr().Is4() {
		return nil, nil, fmt.Errorf("only IPv4 prefixes supported, got %s", ip)
	}
	if name == "" {
		name = "gorelay"
	}

	if err := recoverPriorTunnelRun(workingDir); err != nil {
		return nil, nil, err
	}

	origIface, origGateway, origIfindex, err := defaultRoute()
	if err != nil {
		return nil, nil, fmt.Errorf("snapshot default route: %w", err)
	}
	origLuid, err := windowsConvertIndexToLuid(uint32(origIfindex))
	if err != nil {
		return nil, nil, fmt.Errorf("get LUID for %s: %w", origIface, err)
	}

	adapter, err := wintunCreateAdapter(name)
	if err != nil {
		return nil, nil, err
	}
	tunLuid := adapter.LUID()

	addr4 := ip.Addr().As4()
	if err := windowsAssignInterfaceAddr(tunLuid, addr4, uint8(ip.Bits())); err != nil {
		adapter.Close()
		return nil, nil, fmt.Errorf("assign IP %s: %w", ip, err)
	}

	var installedBypass []netip.Addr
	addBypass := func(targets []netip.Addr, label string) {
		for _, target := range targets {
			if err := windowsAddRoute(origLuid, target, 32, origGateway, 10); err != nil {
				slog.Warn("tunnel: bypass route failed",
					"ip", target, "kind", label, "via", origIface, "err", err)
				continue
			}
			installedBypass = append(installedBypass, target)
		}
	}

	dnsList, hostsList := collectBypassTargets(origGateway, origIface)
	addBypass(dnsList, "dns")
	addBypass(hostsList, "hosts")

	if err := windowsAddRoute(tunLuid, netip.IPv4Unspecified(), 0, ip.Addr(), 1); err != nil {
		for _, target := range installedBypass {
			_ = windowsDelRoute(origLuid, target, 32)
		}
		adapter.Close()
		return nil, nil, fmt.Errorf("default route via %s: %w", name, err)
	}

	session, err := adapter.StartSession(0x80000)
	if err != nil {
		_ = windowsDelRoute(tunLuid, netip.IPv4Unspecified(), 0)
		for _, target := range installedBypass {
			_ = windowsDelRoute(origLuid, target, 32)
		}
		adapter.Close()
		return nil, nil, fmt.Errorf("start WinTun session: %w", err)
	}

	outbound.SetBypassInterface(origIface)

	persistTunnelInstalled(workingDir, name, origIface, ip,
		installedBypass, len(dnsList), len(hostsList))

	t := &windowsTUN{
		adapter: adapter,
		session: session,
		name:    name,
		mtu:     windowsDefaultMTU,
	}

	restore := func() error {
		outbound.ClearBypassInterface()
		for _, target := range installedBypass {
			_ = windowsDelRoute(origLuid, target, 32)
		}
		_ = windowsDelRoute(tunLuid, netip.IPv4Unspecified(), 0)
		err := t.Close()
		_ = deleteTunnelState(workingDir)
		return err
	}
	return t, restore, nil
}
