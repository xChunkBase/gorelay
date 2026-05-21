//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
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

func netlinkAddDefaultRouteViaTUN(fd int, ifindex int, metric uint32, seq uint32) error {
	const totalLen = 44
	msg := make([]byte, totalLen)

	binary.NativeEndian.PutUint32(msg[0:4], totalLen)
	binary.NativeEndian.PutUint16(msg[4:6], unix.RTM_NEWROUTE)
	binary.NativeEndian.PutUint16(msg[6:8],
		unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	binary.NativeEndian.PutUint32(msg[8:12], seq)

	msg[16] = unix.AF_INET
	msg[17] = 0
	msg[18] = 0
	msg[19] = 0
	msg[20] = unix.RT_TABLE_MAIN
	msg[21] = unix.RTPROT_BOOT
	msg[22] = unix.RT_SCOPE_LINK
	msg[23] = unix.RTN_UNICAST
	binary.NativeEndian.PutUint32(msg[24:28], 0)

	binary.NativeEndian.PutUint16(msg[28:30], 8)
	binary.NativeEndian.PutUint16(msg[30:32], unix.RTA_OIF)
	binary.NativeEndian.PutUint32(msg[32:36], uint32(ifindex))

	binary.NativeEndian.PutUint16(msg[36:38], 8)
	binary.NativeEndian.PutUint16(msg[38:40], unix.RTA_PRIORITY)
	binary.NativeEndian.PutUint32(msg[40:44], metric)

	return netlinkRequest(fd, msg, seq)
}

func netlinkAddHostRoute(fd int, dst netip.Addr, ifindex int, gateway netip.Addr, seq uint32) error {
	if !dst.Is4() {
		return fmt.Errorf("only IPv4 dst supported, got %s", dst)
	}
	const totalLen = 52
	msg := make([]byte, totalLen)

	binary.NativeEndian.PutUint32(msg[0:4], totalLen)
	binary.NativeEndian.PutUint16(msg[4:6], unix.RTM_NEWROUTE)
	binary.NativeEndian.PutUint16(msg[6:8],
		unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	binary.NativeEndian.PutUint32(msg[8:12], seq)

	msg[16] = unix.AF_INET
	msg[17] = 32
	msg[18] = 0
	msg[19] = 0
	msg[20] = unix.RT_TABLE_MAIN
	msg[21] = unix.RTPROT_BOOT
	msg[22] = unix.RT_SCOPE_UNIVERSE
	msg[23] = unix.RTN_UNICAST
	binary.NativeEndian.PutUint32(msg[24:28], 0)

	dst4 := dst.As4()
	binary.NativeEndian.PutUint16(msg[28:30], 8)
	binary.NativeEndian.PutUint16(msg[30:32], unix.RTA_DST)
	copy(msg[32:36], dst4[:])

	binary.NativeEndian.PutUint16(msg[36:38], 8)
	binary.NativeEndian.PutUint16(msg[38:40], unix.RTA_OIF)
	binary.NativeEndian.PutUint32(msg[40:44], uint32(ifindex))

	gw4 := gateway.As4()
	binary.NativeEndian.PutUint16(msg[44:46], 8)
	binary.NativeEndian.PutUint16(msg[46:48], unix.RTA_GATEWAY)
	copy(msg[48:52], gw4[:])

	return netlinkRequest(fd, msg, seq)
}

func netlinkDelHostRoute(fd int, dst netip.Addr, ifindex int, seq uint32) error {
	if !dst.Is4() {
		return fmt.Errorf("only IPv4 dst supported, got %s", dst)
	}
	const totalLen = 44
	msg := make([]byte, totalLen)

	binary.NativeEndian.PutUint32(msg[0:4], totalLen)
	binary.NativeEndian.PutUint16(msg[4:6], unix.RTM_DELROUTE)
	binary.NativeEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:12], seq)

	msg[16] = unix.AF_INET
	msg[17] = 32
	msg[20] = unix.RT_TABLE_MAIN
	msg[22] = unix.RT_SCOPE_UNIVERSE
	msg[23] = unix.RTN_UNICAST

	dst4 := dst.As4()
	binary.NativeEndian.PutUint16(msg[28:30], 8)
	binary.NativeEndian.PutUint16(msg[30:32], unix.RTA_DST)
	copy(msg[32:36], dst4[:])

	binary.NativeEndian.PutUint16(msg[36:38], 8)
	binary.NativeEndian.PutUint16(msg[38:40], unix.RTA_OIF)
	binary.NativeEndian.PutUint32(msg[40:44], uint32(ifindex))

	return netlinkRequest(fd, msg, seq)
}

var tunnelInterfacePrefixes = []string{
	"tun", "tap", "utun",
	"wg",
	"gorelay",
	"nordlynx", "proton", "mullvad",
	"ipsec", "gre", "sit", "ip6tnl",
}

func isTunnelInterface(name string) bool {
	for _, p := range tunnelInterfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func defaultRoute() (iface string, gateway netip.Addr, ifindex int, err error) {
	data, ferr := os.ReadFile("/proc/net/route")
	if ferr != nil {
		return "", netip.Addr{}, 0, fmt.Errorf("read /proc/net/route: %w", ferr)
	}

	var bestIface string
	var bestGateway netip.Addr
	var bestMetric uint32
	found := false

	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(fields[3], 16, 16)
		if flags&0x1 == 0 {
			continue
		}

		metric64, _ := strconv.ParseUint(fields[6], 10, 32)
		metric := uint32(metric64)
		if found && metric >= bestMetric {
			continue
		}

		var gw netip.Addr
		if gwHex := fields[2]; len(gwHex) == 8 {
			var gwb [4]byte
			ok := true
			for j := 0; j < 4; j++ {
				b, perr := strconv.ParseUint(gwHex[j*2:j*2+2], 16, 8)
				if perr != nil {
					ok = false
					break
				}
				gwb[3-j] = byte(b)
			}
			if ok {
				gw, _ = netip.AddrFromSlice(gwb[:])
			}
		}

		bestIface = fields[0]
		bestGateway = gw
		bestMetric = metric
		found = true
	}

	if !found {
		return "", netip.Addr{}, 0, errors.New("no default route found in /proc/net/route")
	}

	if isTunnelInterface(bestIface) {
		return "", netip.Addr{}, 0, fmt.Errorf(
			"default route is via tunnel interface %q (another VPN or tunnel — e.g. sing-box, WireGuard, OpenVPN, NordVPN — appears to be active). Stop it before starting gorelay --tunnel",
			bestIface)
	}

	ifindex, err = ifIndexByName(bestIface)
	if err != nil {
		return "", netip.Addr{}, 0, err
	}
	return bestIface, bestGateway, ifindex, nil
}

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
