package nebulagvisor

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/examples/demo"

	"github.com/stretchr/testify/require"
)

func TestDialContextAddressAndCancellation(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	node, err := nebula.New(t.Context(), opts[0])
	require.NoError(t, err)
	defer node.Close()
	n, err := NewNetwork(node, Options{}, nebula.RouteTable{})
	require.NoError(t, err)
	defer n.Close()
	for _, tc := range []struct{ network, address string }{
		{"tcp4", "[fd13::2]:443"},
		{"udp6", "10.13.0.2:53"},
		{"udp", "[::ffff:10.13.0.2]:53"},
		{"tcp", "mesh.example:443"},
		{"udp6", "[fd13::2%lo]:53"},
		{"unix", "10.13.0.1:53"},
	} {
		conn, err := n.DialContext(t.Context(), tc.network, tc.address)
		require.Error(t, err)
		require.Nil(t, conn)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, proto := range []string{"tcp", "udp"} {
		_, err := n.DialContext(ctx, proto, "10.13.0.2:53")
		require.ErrorIs(t, err, context.Canceled)
	}
}

func TestGatewayFallbackWithCustomSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, first, second := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	subnet := netip.MustParsePrefix("192.0.2.0/24")
	for _, gw := range []*demo.Host{&first, &second} {
		gw.RoutedPrefixes = []netip.Prefix{subnet}
		gw.CertificateRoutes = gw.RoutedPrefixes
	}
	nodes, err := demo.NewNodes(ctx, "tcp", client, first, second)
	require.NoError(t, err)
	for _, n := range nodes {
		t.Cleanup(func() { n.Close() })
		require.NoError(t, n.Start())
	}
	delivered := make(chan nebula.PeerID, 2)
	for _, gateway := range nodes[1:] {
		port, e := gateway.OpenIPPort(nebula.IPPortOptions{Deliver: func(nebula.PeerID, []byte) {
			select {
			case delivered <- gateway.ID():
			case <-ctx.Done():
			}
		}})
		require.NoError(t, e)
		t.Cleanup(func() { port.Close() })
		require.NoError(t, nodes[0].ConnectPeerID(ctx, gateway.ID()))
	}
	static, err := nebula.NewRouteTable(nodes[0].Cluster(), []nebula.Route{{Prefix: subnet, Via: first.ID}})
	require.NoError(t, err)
	override := netip.MustParseAddr("192.0.2.2")
	network, err := NewNetwork(nodes[0], Options{ResolveNextHop: func(ip netip.Addr, _ []byte) (nebula.PeerID, error) {
		if ip == override {
			return second.ID, nil
		}
		return nebula.PeerID{}, fmt.Errorf("no custom route for %s: %w", ip, nebula.ErrNextHopRequired)
	}}, static)
	require.NoError(t, err)
	defer network.Close()
	for _, tc := range []struct {
		ip   netip.Addr
		peer nebula.PeerID
	}{{override, second.ID}, {netip.MustParseAddr("192.0.2.1"), first.ID}} {
		c, e := network.DialUDP(netip.AddrPortFrom(tc.ip, 53))
		require.NoError(t, e)
		_, e = c.Write([]byte("query"))
		require.NoError(t, c.Close())
		require.NoError(t, e)
		select {
		case got := <-delivered:
			require.Equal(t, tc.peer, got)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
