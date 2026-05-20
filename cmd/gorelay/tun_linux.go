//go:build linux

package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const linuxDefaultMTU = 1500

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

func (t *linuxTUN) File() *os.File { return t.file }
func (t *linuxTUN) MTU() int       { return t.mtu }
func (t *linuxTUN) Name() string   { return t.name }
func (t *linuxTUN) Close() error   { return t.file.Close() }

func openTUN(name string, ip netip.Prefix) (tunDevice, restoreFn, error) {
	if name == "" {
		name = "gorelay0"
	}
	if len(name) >= unix.IFNAMSIZ {
		return nil, nil, fmt.Errorf("interface name too long: %q", name)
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

	ifindex, err := ifIndexByName(actualName)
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

	if err := netlinkAddrAdd(nl, ifindex, ip, 1); err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("addr add %s on %s: %w", ip, actualName, err)
	}
	if err := netlinkLinkUp(nl, ifindex, 2); err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("link up %s: %w", actualName, err)
	}

	t := &linuxTUN{file: f, name: actualName, mtu: linuxDefaultMTU}
	restore := func() error { return f.Close() }
	return t, restore, nil
}
