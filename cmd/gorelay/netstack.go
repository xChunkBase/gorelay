//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const tunnelNICID tcpip.NICID = 1

func runNetstack(ctx context.Context, file *os.File, mtu int, onFlow tunnelFlowFn) error {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer s.Close()

	ep, err := fdbased.New(&fdbased.Options{
		FDs: []int{int(file.Fd())},
		MTU: uint32(mtu),
	})
	if err != nil {
		return fmt.Errorf("fdbased: %w", err)
	}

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
