package waysplice

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestPrimaryPathPolicy(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	for i := range f.opts {
		member := f.cfg.Members[i]
		member.Transit = i == 1
		f.opts[i].Topology = Topology{Automatic: true, Members: []Member{member}}
		f.opts[i].MaintenanceInterval = time.Hour
	}
	aMember, hub, bMember := f.cfg.Members[0], f.cfg.Members[1], f.cfg.Members[2]
	f.opts[0].PathPolicy = PathPolicy{Default: DirectOnly, Peers: map[netip.Addr]PathMode{bMember.IPv4: RelayOnly}}
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{hub.Endpoints[0], bMember.Endpoints[0]}
	f.opts[2].Auth.TrustedEndpoints = []Endpoint{hub.Endpoints[0], aMember.Endpoints[0]}
	f.opts[2].Transport.HideEndpoints = true
	f.start()
	a, h, b := f.nodes[0], f.nodes[1], f.nodes[2]
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	_, found := a.LookupPeer(bMember.IPv4)
	require.False(t, found)
	// Both directions enforce the rule when the cluster grant supplies the address
	// for a peer that was unknown at the start of the physical handshake.
	_, err := b.ConnectEndpoint(ctx, aMember.Endpoints[0])
	require.Error(t, err)
	_, err = a.ConnectEndpoint(ctx, bMember.Endpoints[0])
	require.ErrorIs(t, err, ErrPathPolicy)
	_, found = a.PreferredPath(b.ID())
	require.False(t, found)

	for _, node := range []*Node{a, b} {
		got, err := node.ConnectEndpoint(ctx, hub.Endpoints[0])
		require.NoError(t, err)
		require.Equal(t, h.ID(), got)
	}
	require.Eventually(t, func() bool { return h.preferredSession(b.ID(), true) != nil }, time.Second, time.Millisecond)
	require.NoError(t, a.ConnectPeer(ctx, bMember.IPv6))
	path, found := a.PreferredPath(b.ID())
	require.True(t, found)
	require.Equal(t, []PeerID{a.ID(), h.ID(), b.ID()}, path.Circuit)
	id, configured, effective := a.PeerPathPolicyByIP(bMember.IPv6)
	require.Equal(t, b.ID(), id)
	require.Equal(t, RelayOnly, configured)
	require.Equal(t, RelayOnly, effective)

	require.NoError(t, a.ApplyPathPolicy(PathPolicy{Peers: map[netip.Addr]PathMode{
		bMember.IPv4: RelayOnly,
		bMember.IPv6: DirectOnly,
	}}))
	_, found = a.PreferredPath(b.ID())
	require.False(t, found)
	require.ErrorIs(t, a.ConnectPeer(ctx, bMember.IPv6), ErrPathPolicy)

	require.NoError(t, a.ApplyPathPolicy(PathPolicy{Default: DirectOnly}))
	require.ErrorIs(t, a.ConnectPeer(ctx, bMember.IPv6), ErrPeerUnavailable)
	require.NotNil(t, a.preferredSession(h.ID(), true))
}

func TestChaosAutomaticRelayWithdrawal(t *testing.T) {
	// Only the two ends know the respective entry addresses. Intermediates
	// accept new circuits on their live legs even with hidden endpoints.
	f := newFixture(t, "tcp", "tcp", "udp", "both")
	edges := [][2]int{{0, 1}, {1, 3}, {2, 3}}
	for i := range f.opts {
		self := f.cfg.Members[i]
		self.Transit = i == 1 || i == 3
		f.opts[i].Topology = Topology{Network: "lab", Automatic: true, Members: []Member{self}}
		f.opts[i].Transport.HideEndpoints = true
	}
	for _, e := range edges {
		endpoints := f.cfg.Members[e[1]].Endpoints
		ep := endpoints[0]
		for _, candidate := range endpoints {
			if candidate.Network == f.cfg.Members[e[0]].Endpoints[0].Network {
				ep = candidate
				break
			}
		}
		f.opts[e[0]].Auth.TrustedEndpoints = []Endpoint{ep}
	}
	f.start()
	for _, e := range edges {
		entry := f.opts[e[0]].Auth.TrustedEndpoints[0]
		id, err := f.nodes[e[0]].ConnectEndpoint(t.Context(), entry)
		require.NoError(t, err)
		require.Equal(t, f.nodes[e[1]].ID(), id)
		require.Eventually(t, func() bool { return f.nodes[e[1]].preferredSession(f.nodes[e[0]].ID(), true) != nil }, time.Second, time.Millisecond)
	}
	a, b := f.nodes[0], f.nodes[2]
	require.NoError(t, a.ConnectPeer(t.Context(), b.Addresses().IPv6))
	path, ok := a.PreferredPath(b.ID())
	require.True(t, ok)
	require.Equal(t, []PeerID{a.ID(), f.nodes[1].ID(), f.nodes[3].ID(), b.ID()}, path.Circuit)
	view := f.opts[1].Topology
	view.Members[0].Transit = false
	require.NoError(t, f.nodes[1].ApplyTopology(t.Context(), view))
	require.Eventually(t, func() bool { _, ok := a.PreferredPath(b.ID()); return !ok }, 2*time.Second, time.Millisecond)
	require.Error(t, a.ConnectPeerID(t.Context(), b.ID()))
	view.Members[0].Transit = true
	require.NoError(t, f.nodes[1].ApplyTopology(t.Context(), view))
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
}

func TestAutomaticRoutingAndServiceWithdrawal(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	dst := netip.MustParseAddr("172.30.0.23")
	lan := netip.MustParsePrefix("172.30.0.0/24")
	def := netip.MustParsePrefix("0.0.0.0/0")
	vip := netip.MustParseAddr("10.13.0.200")
	group := netip.MustParseAddr("239.1.1.1")
	var revoked atomic.Bool
	for i := range f.opts {
		m := f.cfg.Members[i]
		if i > 0 {
			p := lan
			if i == 1 {
				p = def
			}
			m.AnycastIPs = []netip.Addr{vip}
			m.RoutedPrefixes = []netip.Prefix{p}
			m.MulticastGroups = []netip.Addr{group}
			f.opts[i].Auth.Certificates = f.issue(m.IPv4, pki.Scope{AnycastIPs: m.AnycastIPs, RoutedPrefixes: m.RoutedPrefixes})
		}
		f.opts[i].Topology = Topology{Network: "lab", Members: []Member{m}, Automatic: true, EnableMulticast: true, EnableBroadcast: true}
	}
	site := f.cfg.Members[2].ID
	f.opts[0].Auth.CheckChain = func(_ context.Context, check ChainCheck) (time.Time, error) {
		if revoked.Load() && check.Member == site && check.Purpose == ClusterGrant {
			return time.Time{}, errors.New("site withdrawn")
		}
		return time.Time{}, nil
	}
	f.opts[0].Topology.AcceptRoutes = ImportedRoutes{{Prefix: lan}, {Prefix: def}}
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{f.cfg.Members[1].Endpoints[0], f.cfg.Members[2].Endpoints[0]}
	f.start()
	a := f.nodes[0]
	type delivery struct {
		peer PeerID
		dst  netip.Addr
	}
	ch := make(chan delivery, 16)
	var ports []*IPPort
	for _, node := range f.nodes {
		port, err := node.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) {
			ip, _ := parseInnerPacket(b)
			ch <- delivery{node.ID(), ip.destination}
		}})
		require.NoError(t, err)
		ports = append(ports, port)
	}
	send := func(dst netip.Addr) {
		t.Helper()
		require.NoError(t, ports[0].WriteIP(PeerID{}, testIPv4(a.Addresses().IPv4, dst, "payload")))
	}
	next := func() delivery {
		t.Helper()
		select {
		case d := <-ch:
			return d
		case <-time.After(3 * time.Second):
			t.Fatal("missing packet")
			return delivery{}
		}
	}
	for i, ep := range f.opts[0].Auth.TrustedEndpoints {
		_, err := a.ConnectEndpoint(t.Context(), ep)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return len(a.AnycastMembers(vip)) == i+1 }, 2*time.Second, time.Millisecond)
		if i == 0 {
			send(vip)
			require.Equal(t, delivery{f.nodes[1].id, vip}, next())
		}
	}
	send(vip)
	require.Equal(t, delivery{f.nodes[1].id, vip}, next())
	send(dst)
	require.Equal(t, delivery{site, dst}, next())
	require.NoError(t, ports[2].WriteIP(PeerID{}, testIPv4(dst, a.Addresses().IPv4, "response")))
	require.Equal(t, a.ID(), next().peer)
	for _, ip := range []netip.Addr{group, limitedBroadcast} {
		send(ip)
		require.ElementsMatch(t, []PeerID{site, f.nodes[1].id}, []PeerID{next().peer, next().peer})
	}
	// A reply to a UDP request from the default gateway must use that
	// gateway even though the site advertises a more specific route.
	datagram := func(src, dst netip.Addr, sport, dport uint16) []byte {
		var udp [8]byte
		binary.BigEndian.PutUint16(udp[:2], sport)
		binary.BigEndian.PutUint16(udp[2:4], dport)
		binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
		b := testIPv4(src, dst, string(udp[:]))
		b[9] = 17
		return b
	}
	incoming := datagram(dst, a.Addresses().IPv4, 50500, 53)
	require.NoError(t, ports[1].WriteIP(PeerID{}, incoming))
	require.Equal(t, a.ID(), next().peer)
	response := datagram(a.Addresses().IPv4, dst, 53, 50500)
	require.NoError(t, ports[0].WriteIP(PeerID{}, response))
	require.Equal(t, delivery{f.nodes[1].id, dst}, next())
	revoked.Store(true)
	require.NoError(t, a.Revalidate(t.Context()))
	send(dst)
	require.Equal(t, delivery{f.nodes[1].id, dst}, next())
}

func TestResolveNextHopDuringGatewayLookup(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	site := f.cfg.Members[2].ID
	lan := netip.MustParsePrefix("172.30.0.0/24")
	f.cfg.Members[2].RoutedPrefixes = []netip.Prefix{lan}
	f.opts[2].Auth.Certificates = f.issue(f.ips[2], pki.Scope{RoutedPrefixes: []netip.Prefix{lan}})
	verifying, resume := make(chan struct{}, 1), make(chan struct{})
	defer close(resume)
	f.opts[0].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
		if c.Member == site && c.Purpose == ClusterGrant {
			select {
			case verifying <- struct{}{}:
			default:
			}
			select {
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			case <-resume:
			}
		}
		return time.Time{}, nil
	}
	f.startDiscovery(1, -1, 1)
	client := f.nodes[0]
	cfg := f.opts[0].Topology
	cfg.Automatic, cfg.AcceptRoutes = true, ImportedRoutes{{Prefix: lan}}
	require.NoError(t, client.ApplyTopology(t.Context(), cfg))
	port, err := client.OpenIPPort(IPPortOptions{
		Deliver: func(PeerID, []byte) {},
		ResolveNextHop: func(_ netip.Addr, b []byte) (PeerID, error) {
			if string(b[20:]) == "discover" {
				return PeerID{}, ErrNextHopRequired
			}
			return PeerID{}, ErrPathPolicy
		},
	})
	require.NoError(t, err)
	defer port.Close()
	dst := lan.Addr().Next()
	require.NoError(t, port.WriteIP(PeerID{}, testIPv4(f.ips[0], dst, "discover")))
	select {
	case <-verifying:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway lookup did not reach grant verification")
	}
	require.ErrorIs(t, port.WriteIP(PeerID{}, testIPv4(f.ips[0], dst, "denied")), ErrPathPolicy)
	require.Equal(t, 1, port.Stats().Queued)
}

func TestChaosPinnedGatewayWithdrawal(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	lan := netip.MustParsePrefix("172.30.0.0/24")
	dst := lan.Addr().Next()
	exit := netip.MustParsePrefix("0.0.0.0/0")
	rule := ImportedRoute{Prefix: netip.PrefixFrom(lan.Addr(), 25), Via: f.cfg.Members[2].IPv6}
	for i, m := range f.cfg.Members {
		if i > 0 {
			m.RoutedPrefixes = []netip.Prefix{lan}
			f.opts[i].Auth.Certificates = f.issue(m.IPv4, pki.Scope{RoutedPrefixes: []netip.Prefix{exit}})
		}
		f.opts[i].Topology = Topology{Automatic: true, Members: []Member{m}}
	}
	f.opts[0].Topology.AcceptRoutes = ImportedRoutes{{Prefix: lan}, rule}
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{f.cfg.Members[1].Endpoints[0], f.cfg.Members[2].Endpoints[0]}
	f.start()
	client, other, gateway := f.nodes[0], f.nodes[1], f.nodes[2]
	results := make(chan TransmitResult, 8)
	delivered := make(chan PeerID, 8)
	for i, n := range f.nodes {
		opts := IPPortOptions{Deliver: func(PeerID, []byte) { delivered <- n.ID() }}
		if i == 0 {
			opts.ObserveTransmit = func(r TransmitResult) { results <- r }
		}
		port, err := n.OpenIPPort(opts)
		require.NoError(t, err)
		defer port.Close()
	}
	packet := testIPv4(f.ips[0], dst, "out")
	receive := func(want PeerID) {
		t.Helper()
		select {
		case got := <-delivered:
			require.Equal(t, want, got)
		case <-time.After(4 * time.Second):
			t.Fatal("missing delivery")
		}
	}
	send := func(want PeerID) {
		t.Helper()
		require.NoError(t, client.port.WriteIP(PeerID{}, packet))
		select {
		case result := <-results:
			if want == (PeerID{}) {
				require.ErrorIs(t, result.Err, ErrPeerUnavailable)
				return
			}
			require.NoError(t, result.Err)
			require.Equal(t, want, result.Peer)
		case <-time.After(4 * time.Second):
			t.Fatal("missing transmission result")
		}
		receive(want)
	}
	_, err := client.ConnectEndpoint(t.Context(), f.opts[0].Auth.TrustedEndpoints[0])
	require.NoError(t, err)
	_, err = client.ResolveIP(t.Context(), dst)
	require.NoError(t, err)
	got, id := client.DownstreamGateway(dst)
	require.Equal(t, rule, got)
	require.Zero(t, id)
	send(PeerID{})
	require.ErrorIs(t, client.port.WriteIP(other.ID(), packet), ErrAddressUnauthorized)
	_, err = client.ConnectEndpoint(t.Context(), f.opts[0].Auth.TrustedEndpoints[1])
	require.NoError(t, err)

	// An inbound flow from the other authorized site must not redirect its reply.
	require.NoError(t, other.port.WriteIP(PeerID{}, testIPv4(dst, f.ips[0], "in")))
	receive(client.ID())
	send(gateway.ID())
	cfg := f.opts[2].Topology
	cfg.Members[0].RoutedPrefixes = nil
	require.NoError(t, gateway.ApplyTopology(t.Context(), cfg))
	// Deliver the signed withdrawal before the periodic exchange is due.
	_, ok := client.learnIntroduction(t.Context(), gateway.localIntroduction(gateway.policy.Load()).record, nil)
	require.True(t, ok)
	send(PeerID{})
	cfg.Members[0].RoutedPrefixes = []netip.Prefix{exit}
	require.NoError(t, gateway.ApplyTopology(t.Context(), cfg))
	// The next write must rediscover the gateway despite its cached withdrawal.
	send(gateway.ID())
	// The gateway now advertises a supernet. Only its pinned slice is imported.
	require.NoError(t, gateway.port.WriteIP(PeerID{}, testIPv4(dst, f.ips[0], "return")))
	receive(client.ID())
}

func TestImportedRouteValidation(t *testing.T) {
	f := newFixture(t, "tcp")
	self := f.cfg.Members[0]
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	cfg := Topology{Automatic: true, Members: []Member{self}}
	for _, via := range []netip.Addr{self.IPv6, netip.MustParseAddr("10.13.0.200"), prefix.Addr()} {
		cfg.AcceptRoutes = ImportedRoutes{{Prefix: prefix, Via: via}}
		require.ErrorContains(t, cfg.Validate(f.cluster, self.ID), "invalid gateway")
	}
	cfg.AcceptRoutes = ImportedRoutes{{Prefix: prefix}, {Prefix: prefix, Via: netip.MustParseAddr("fd42::24")}}
	require.ErrorContains(t, cfg.Validate(f.cluster, self.ID), "duplicate route")
}
