//go:build darwin || freebsd

package tunnel

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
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

func assignInterfaceAddr(name string, ip netip.Prefix) error {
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
