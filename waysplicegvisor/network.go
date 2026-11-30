package waysplicegvisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"gopkg.d7z.net/waysplice"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Network owns a dual-stack mesh NIC and user-space socket stack.
type Network struct{ stack *stack.Stack }

// NewNetwork attaches the node's exclusive IP port and assigns its certified addresses.
// A custom selector returning waysplice.ErrNextHopRequired falls back to the static
// table and then, in automatic mode, to discovery. Other errors end selection.
func NewNetwork(n *waysplice.Node, opts Options, routes waysplice.RouteTable) (*Network, error) {
	if routes.Len() > 0 {
		custom := opts.ResolveNextHop
		opts.ResolveNextHop = routes.ResolveNextHop
		if custom != nil {
			opts.ResolveNextHop = func(ip netip.Addr, packet []byte) (waysplice.PeerID, error) {
				if via, err := custom(ip, packet); !errors.Is(err, waysplice.ErrNextHopRequired) {
					return via, err
				}
				return routes.ResolveNextHop(ip, packet)
			}
		}
	}
	ep, err := NewEndpoint(n, opts)
	if err != nil {
		return nil, err
	}
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	const nic = 1
	if e := s.CreateNIC(nic, ep); e != nil {
		ep.Close()
		s.Destroy()
		return nil, fmt.Errorf("create mesh NIC: %s", e)
	}
	c := n.Cluster()
	var table []tcpip.Route
	addresses := n.Addresses()
	for _, addr := range append([]netip.Addr{addresses.IPv4, addresses.IPv6}, n.LocalAnycastIPs()...) {
		bits := addr.BitLen()
		var properties stack.AddressProperties
		if addr == addresses.IPv4 || addr == addresses.IPv6 {
			bits = c.Subnet(addr).Bits()
		} else {
			properties.PEB = stack.NeverPrimaryEndpoint
		}
		a := tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(addr.AsSlice()), PrefixLen: bits}
		if e := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: family(addr), AddressWithPrefix: a}, properties); e != nil {
			s.Destroy()
			return nil, fmt.Errorf("assign %s: %s", addr, e)
		}
	}
	for _, p := range n.InterfacePrefixes(routes) {
		a := tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(p.Addr().AsSlice()), PrefixLen: p.Bits()}
		table = append(table, tcpip.Route{Destination: a.Subnet(), NIC: nic})
	}
	s.SetRouteTable(table)
	return &Network{s}, nil
}

func family(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func socketAddress(ap netip.AddrPort) (tcpip.FullAddress, error) {
	if !ap.IsValid() || ap.Addr().Is4In6() || ap.Addr().Zone() != "" {
		return tcpip.FullAddress{}, fmt.Errorf("invalid mesh socket address %s", ap)
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, nil
}

// ListenTCP opens a TCP listener at a mesh address.
func (n *Network) ListenTCP(ap netip.AddrPort) (net.Listener, error) {
	a, err := socketAddress(ap)
	if err != nil {
		return nil, err
	}
	c, err := gonet.ListenTCP(n.stack, a, family(ap.Addr()))
	if err != nil {
		return nil, err
	}
	return c, nil
}

// DialTCP connects to a TCP service on the mesh.
func (n *Network) DialTCP(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	a, err := socketAddress(ap)
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialContextTCP(ctx, n.stack, a, family(ap.Addr()))
	if err != nil {
		return nil, err
	}
	return c, nil
}

// DialContext connects to a numeric mesh IP:port over tcp, tcp4, tcp6, udp,
// udp4 or udp6. The context governs establishment of the connection only.
func (n *Network) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return nil, net.UnknownNetworkError(network)
	}
	if len(network) == 4 && ((network[3] == '4') != ap.Addr().Is4()) {
		return nil, &net.AddrError{Err: "address family does not match " + network, Addr: address}
	}
	if network[:3] == "tcp" {
		return n.DialTCP(ctx, ap)
	}
	return n.DialUDP(ap)
}

// ListenUDP opens a UDP packet socket at a mesh address.
func (n *Network) ListenUDP(ap netip.AddrPort) (net.PacketConn, error) {
	a, err := socketAddress(ap)
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialUDP(n.stack, &a, nil, family(ap.Addr()))
	if err != nil {
		return nil, err
	}
	return c, nil
}

// DialUDP opens a connected UDP socket to a fixed mesh destination.
func (n *Network) DialUDP(ap netip.AddrPort) (net.Conn, error) {
	a, err := socketAddress(ap)
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialUDP(n.stack, nil, &a, family(ap.Addr()))
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Close detaches the NIC and closes the stack.
func (n *Network) Close() { n.stack.Destroy() }
