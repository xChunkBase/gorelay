//go:build windows

package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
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
		if errno, ok := err.(syscall.Errno); ok && errno == 0 {
			return 0, fmt.Errorf("wintun: send buffer full")
		}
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

	adapter, err := wintunCreateAdapter(name)
	if err != nil {
		return nil, nil, err
	}

	luid := adapter.LUID()

	addr4 := ip.Addr().As4()
	if err := windowsAssignInterfaceAddr(luid, addr4, uint8(ip.Bits())); err != nil {
		adapter.Close()
		return nil, nil, fmt.Errorf("assign IP %s: %w", ip, err)
	}

	session, err := adapter.StartSession(0x80000)
	if err != nil {
		adapter.Close()
		return nil, nil, fmt.Errorf("start WinTun session: %w", err)
	}

	t := &windowsTUN{
		adapter: adapter,
		session: session,
		name:    name,
		mtu:     windowsDefaultMTU,
	}

	if err := writeTunnelState(workingDir, tunnelState{
		PID:     os.Getpid(),
		TUNName: name,
	}); err != nil {
		slog.Warn("write tunnel state", "err", err)
	}

	slog.Info("tunnel up", "iface", name, "ip", ip)

	restore := func() error {
		err := t.Close()
		_ = deleteTunnelState(workingDir)
		return err
	}
	return t, restore, nil
}
