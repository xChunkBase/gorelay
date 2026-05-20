//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func netlinkSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, fmt.Errorf("netlink socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("netlink bind: %w", err)
	}
	return fd, nil
}

func ifIndexByName(name string) (int, error) {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return 0, fmt.Errorf("ioctl socket: %w", err)
	}
	defer unix.Close(s)

	var req struct {
		Name  [unix.IFNAMSIZ]byte
		Index int32
		_     [20]byte
	}
	copy(req.Name[:], name)

	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(s),
		uintptr(unix.SIOCGIFINDEX),
		uintptr(unsafe.Pointer(&req)),
	); errno != 0 {
		return 0, fmt.Errorf("SIOCGIFINDEX %q: %w", name, errno)
	}
	return int(req.Index), nil
}

func netlinkAddrAdd(fd int, ifindex int, ip netip.Prefix, seq uint32) error {
	if !ip.Addr().Is4() {
		return fmt.Errorf("only IPv4 prefixes supported, got %s", ip)
	}
	addr := ip.Addr().As4()
	prefixlen := uint8(ip.Bits())

	const totalLen = 40
	msg := make([]byte, totalLen)

	binary.NativeEndian.PutUint32(msg[0:4], totalLen)
	binary.NativeEndian.PutUint16(msg[4:6], unix.RTM_NEWADDR)
	binary.NativeEndian.PutUint16(msg[6:8],
		unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE)
	binary.NativeEndian.PutUint32(msg[8:12], seq)

	msg[16] = unix.AF_INET
	msg[17] = prefixlen
	msg[18] = 0
	msg[19] = unix.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(msg[20:24], uint32(ifindex))

	binary.NativeEndian.PutUint16(msg[24:26], 8)
	binary.NativeEndian.PutUint16(msg[26:28], unix.IFA_LOCAL)
	copy(msg[28:32], addr[:])

	binary.NativeEndian.PutUint16(msg[32:34], 8)
	binary.NativeEndian.PutUint16(msg[34:36], unix.IFA_ADDRESS)
	copy(msg[36:40], addr[:])

	return netlinkRequest(fd, msg, seq)
}

func netlinkLinkUp(fd int, ifindex int, seq uint32) error {
	const totalLen = 32
	msg := make([]byte, totalLen)

	binary.NativeEndian.PutUint32(msg[0:4], totalLen)
	binary.NativeEndian.PutUint16(msg[4:6], unix.RTM_NEWLINK)
	binary.NativeEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:12], seq)

	msg[16] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(msg[20:24], uint32(ifindex))
	binary.NativeEndian.PutUint32(msg[24:28], unix.IFF_UP)
	binary.NativeEndian.PutUint32(msg[28:32], unix.IFF_UP)

	return netlinkRequest(fd, msg, seq)
}

func netlinkRequest(fd int, msg []byte, seq uint32) error {
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, msg, 0, sa); err != nil {
		return fmt.Errorf("netlink sendto: %w", err)
	}

	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("netlink recvfrom: %w", err)
		}

		for data := buf[:n]; len(data) >= 16; {
			length := binary.NativeEndian.Uint32(data[0:4])
			if length < 16 || int(length) > len(data) {
				return fmt.Errorf("netlink: bad message length %d", length)
			}
			msgType := binary.NativeEndian.Uint16(data[4:6])
			msgSeq := binary.NativeEndian.Uint32(data[8:12])

			if msgSeq == seq && msgType == unix.NLMSG_ERROR {
				errCode := int32(binary.NativeEndian.Uint32(data[16:20]))
				if errCode == 0 {
					return nil
				}
				return fmt.Errorf("netlink: %w", syscall.Errno(-errCode))
			}

			aligned := (length + 3) &^ 3
			if int(aligned) >= len(data) {
				break
			}
			data = data[aligned:]
		}
	}
}
