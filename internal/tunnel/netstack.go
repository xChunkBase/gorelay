package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const tunnelNICID tcpip.NICID = 1

func runNetstack(ctx context.Context, tun tunDevice, onFlow tunnelFlowFn) error {
	mtu := uint32(tun.MTU())

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer s.Close()

	ep := channel.New(512, mtu, "")
	defer ep.Close()

	if tcpErr := s.CreateNIC(tunnelNICID, ep); tcpErr != nil {
		return fmt.Errorf("create NIC: %v", tcpErr)
	}
	if tcpErr := s.SetPromiscuousMode(tunnelNICID, true); tcpErr != nil {
		return fmt.Errorf("set promisc: %v", tcpErr)
	}
	if tcpErr := s.SetSpoofing(tunnelNICID, true); tcpErr != nil {
		return fmt.Errorf("set spoofing: %v", tcpErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunnelNICID},
	})

	go pumpInbound(tun, ep, int(mtu))
	go pumpOutbound(ctx, tun, ep)

	fwd := tcp.NewForwarder(s, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		gvep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			slog.Debug("tunnel: endpoint create failed", "err", tcpErr)
			r.Complete(true)
			return
		}
		r.Complete(false)

		conn := gonet.NewTCPConn(&wq, gvep)
		dstIP, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		go onFlow(conn, dstIP, id.LocalPort)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	<-ctx.Done()
	return nil
}

func pumpInbound(tun tunDevice, ep *channel.Endpoint, mtu int) {
	buf := make([]byte, mtu)
	for {
		n, err := tun.ReadPacket(buf)
		if err != nil {
			return
		}
		if n < 1 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(data),
		})
		ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func pumpOutbound(ctx context.Context, tun tunDevice, ep *channel.Endpoint) {
	for {
		pkt := ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		slices := pkt.AsSlices()
		total := 0
		for _, s := range slices {
			total += len(s)
		}
		data := make([]byte, total)
		offset := 0
		for _, s := range slices {
			offset += copy(data[offset:], s)
		}
		pkt.DecRef()
		_, _ = tun.WritePacket(data)
	}
}
