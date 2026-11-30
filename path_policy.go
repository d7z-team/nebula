package waysplice

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// PathMode limits which paths the local node may use for a peer. Auto permits
// direct and relayed paths within the current topology.
type PathMode uint8

const (
	Auto PathMode = iota
	DirectOnly
	RelayOnly
	Blocked
)

func (m PathMode) allowsDirect() bool { return m == Auto || m == DirectOnly }
func (m PathMode) allowsRelay() bool  { return m == Auto || m == RelayOnly }

func (m PathMode) String() string {
	switch m {
	case Auto:
		return "auto"
	case DirectOnly:
		return "direct-only"
	case RelayOnly:
		return "relay-only"
	case Blocked:
		return "blocked"
	default:
		return fmt.Sprintf("PathMode(%d)", m)
	}
}

func (m PathMode) intersect(other PathMode) PathMode {
	switch {
	case m == Auto:
		return other
	case other == Auto || m == other:
		return m
	default:
		return Blocked
	}
}

// PathPolicy sets the default endpoint mode and exceptions for certified
// cluster primary addresses. Either primary applies to the entire member.
// The zero value allows both direct and relayed paths.
type PathPolicy struct {
	Default PathMode
	Peers   map[netip.Addr]PathMode
}

// Validate checks the policy against the cluster's primary address plan.
func (p PathPolicy) Validate(cluster pki.Cluster, local pki.Addresses) error {
	if p.Default != Auto && p.Default != DirectOnly {
		return errors.New("default must be auto or direct-only")
	}
	for ip, mode := range p.Peers {
		if !cluster.ValidPrimary(ip) || ip == local.IPv4 || ip == local.IPv6 {
			return fmt.Errorf("peers: %s must be another member's cluster primary address", ip)
		}
		if mode > RelayOnly {
			return fmt.Errorf("peers: %s must use auto, direct-only or relay-only", ip)
		}
	}
	return nil
}

func (p PathPolicy) modeFor(first, second netip.Addr) PathMode {
	if len(p.Peers) == 0 {
		return p.Default
	}
	a, hasFirst := p.Peers[first]
	b, hasSecond := p.Peers[second]
	switch {
	case hasFirst && hasSecond:
		return a.intersect(b)
	case hasFirst:
		return a
	case hasSecond:
		return b
	default:
		return p.Default
	}
}

func (n *Node) usable(s *session) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.usableLocked(s)
}

func (n *Node) usableLocked(s *session) bool {
	paths := n.peers[s.peer]
	return paths != nil && slices.Contains(paths.sessions, s) && !s.closed.Load() && n.sessionAllowedLocked(s)
}

func (n *Node) sessionAllowedLocked(s *session) bool {
	return time.Now().Before(s.until) && n.pathAllowedLocked(s)
}

func (n *Node) pathAllowedLocked(s *session) bool {
	return s.transportAllowedLocked() && (len(s.path) == 0 || s.lease != nil && s.lease.allowedLocked())
}

func (s *session) transportAllowedLocked() bool {
	_, mode := s.n.peerPathModesLocked(s.peer, s.remoteIdentity.Addresses)
	if len(s.path) == 0 {
		return mode.allowsDirect()
	}
	return mode.allowsRelay()
}

func (n *Node) peerPathModeLocked(peer PeerID) PathMode {
	_, mode := n.peerPathModesLocked(peer, pki.Addresses{})
	return mode
}

func (n *Node) peerPathModesLocked(peer PeerID, addresses pki.Addresses) (configured, effective PathMode) {
	p := n.policy.Load()
	override := n.peerPathOverrides[peer]
	if override != Blocked && len(n.pathPolicy.Peers) != 0 && addresses == (pki.Addresses{}) {
		if member, ok := p.members[peer]; ok {
			addresses = member.addresses()
		} else {
			now := time.Now()
			if intro := n.discovered[peer]; now.Before(intro.authorizedUntil) {
				addresses = intro.Addresses
			} else if paths := n.peers[peer]; paths != nil {
				for _, s := range paths.sessions {
					if !s.closed.Load() && now.Before(s.until) {
						addresses = s.remoteIdentity.Addresses
						break
					}
				}
			}
			// A confirmed conflict retains the binding after the last session closes.
			if hold := n.conflicts[peer]; addresses == (pki.Addresses{}) && !hold.confirmedAt.IsZero() && len(hold.claims) > 0 {
				addresses = hold.claims[0].addresses
				for _, claim := range hold.claims {
					if claim.instance == hold.keep {
						addresses = claim.addresses
						break
					}
				}
			}
		}
	}
	configured = n.pathPolicy.modeFor(addresses.IPv4, addresses.IPv6).intersect(override)
	if configured == Blocked || peer == (PeerID{}) || !n.memberOf(p) {
		return configured, Blocked
	}
	m := p.members[n.id]
	if (m.Restricted || p.members[peer].Restricted) && !slices.Contains(m.Links, peer) {
		return configured, configured.intersect(RelayOnly)
	}
	return configured, configured
}

// ApplyPathPolicy replaces the address-based policy and closes disallowed paths.
// It takes a private copy and may be called before Start.
func (n *Node) ApplyPathPolicy(policy PathPolicy) error {
	n.mu.Lock()
	if n.state == closed || n.ctx.Err() != nil {
		n.mu.Unlock()
		return ErrNodeClosed
	}
	if err := policy.Validate(n.Cluster(), n.Addresses()); err != nil {
		n.mu.Unlock()
		return err
	}
	policy.Peers = maps.Clone(policy.Peers)
	n.pathPolicy = policy
	n.mu.Unlock()
	n.enforcePathPolicy()
	return nil
}

// SetPeerPathPolicy applies a local policy to a node public-key identity and prunes
// disallowed paths. A valid remote identity may be configured before discovery
// or Start. Auto clears its override.
func (n *Node) SetPeerPathPolicy(peer PeerID, mode PathMode) error {
	if peer == n.id || mode > Blocked || peer == (PeerID{}) {
		return ErrPathPolicy
	}
	n.mu.Lock()
	if n.state == closed {
		n.mu.Unlock()
		return ErrNodeClosed
	}
	if mode == Auto {
		delete(n.peerPathOverrides, peer)
	} else {
		n.peerPathOverrides[peer] = mode
	}
	n.mu.Unlock()
	n.enforcePathPolicy()
	return nil
}

// PeerPathPolicy returns the combined local policy and the mode allowed by the
// topology. It does not report whether a path is established.
// The effective mode is Blocked for an invalid or local identity or a closed node.
func (n *Node) PeerPathPolicy(peer PeerID) (configured, effective PathMode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.peerPathPolicyLocked(peer)
}

// PeerPathPolicyByIP reports the policy for a cluster primary address and its
// known owner. With an unknown owner, only the configured mode is meaningful.
func (n *Node) PeerPathPolicyByIP(primary netip.Addr) (peer PeerID, configured, effective PathMode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.Cluster().ValidPrimary(primary) {
		return PeerID{}, Blocked, Blocked
	}
	peer = n.ownerLocked(primary)
	if peer == (PeerID{}) {
		return peer, n.pathPolicy.modeFor(primary, netip.Addr{}), Blocked
	}
	configured, effective = n.peerPathPolicyLocked(peer)
	return peer, configured, effective
}

func (n *Node) peerPathPolicyLocked(peer PeerID) (configured, effective PathMode) {
	configured, effective = n.peerPathModesLocked(peer, pki.Addresses{})
	if peer == n.id || n.state == closed {
		effective = Blocked
	}
	return configured, effective
}

func (n *Node) enforcePathPolicy() {
	n.prunePaths()
	n.udpWrites.Lock()
	//nolint:staticcheck // This barrier waits for UDP writes admitted under the previous policy.
	n.udpWrites.Unlock()
}

type deniedEndpoint struct {
	peer      PeerID
	addresses pki.Addresses
	expires   time.Time
}

func (n *Node) prunePaths() {
	n.mu.Lock()
	now := time.Now()
	for peer, intro := range n.discovered {
		if !now.Before(intro.authorizedUntil) {
			n.forgetIntroductionLocked(peer, intro)
		}
	}
	for ep, entry := range n.deniedUDP {
		_, mode := n.peerPathModesLocked(entry.peer, entry.addresses)
		if !now.Before(entry.expires) || mode.allowsDirect() {
			delete(n.deniedUDP, ep)
		}
	}
	var dead []*session
	expiredPeers := make(map[PeerID]bool)
	for peer, paths := range n.peers {
		var authorized bool
		for i := len(paths.sessions) - 1; i >= 0; i-- {
			s := paths.sessions[i]
			authorized = authorized || now.Before(s.until)
			if n.sessionAllowedLocked(s) {
				continue
			}
			if s.q != nil && !s.transportAllowedLocked() {
				n.deniedUDP[addrPort(s.q.RemoteAddr())] = deniedEndpoint{s.peer, s.remoteIdentity.Addresses, now.Add(time.Minute)}
			}
			n.removeSessionLocked(s)
			dead = append(dead, s)
		}
		// Losing every credential withdraws the backlog. Losing an allowed
		// transport leaves queued packets free to dial the same identity.
		if !authorized && len(paths.sessions) == 0 {
			expiredPeers[peer] = true
		}
	}
	port := n.port
	var leases []*circuitLease
	for l := range n.circuits {
		if !l.allowedLocked() {
			leases = append(leases, l)
		}
	}
	n.mu.Unlock()
	if port != nil {
		port.revalidateQueues(expiredPeers)
	}
	for _, s := range dead {
		s.close()
	}
	for _, l := range leases {
		l.close()
	}
}

type policySocket struct {
	net.PacketConn
	n *Node
}

func (p *policySocket) WriteTo(b []byte, a net.Addr) (int, error) {
	p.n.udpWrites.RLock()
	defer p.n.udpWrites.RUnlock()
	if !p.n.endpointAllowed("udp", addrPort(a), false) {
		return 0, ErrPathPolicy
	}
	return p.PacketConn.WriteTo(b, a)
}

func (p *policySocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, e := p.PacketConn.ReadFrom(b)
		if e != nil {
			return n, a, e
		}
		if p.n.endpointAllowed("udp", addrPort(a), true) {
			return n, a, nil
		}
	}
}

func (n *Node) endpointAllowed(network string, ep netip.AddrPort, in bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.endpointAllowedLocked(network, ep, in)
}

func (n *Node) endpointAllowedLocked(network string, ep netip.AddrPort, in bool) bool {
	if !ep.IsValid() {
		return false
	}
	if network == "udp" {
		if entry, ok := n.deniedUDP[ep]; ok && time.Now().Before(entry.expires) {
			_, mode := n.peerPathModesLocked(entry.peer, entry.addresses)
			if !mode.allowsDirect() {
				return false
			}
		}
	}
	p := n.policy.Load()
	restricted := !n.memberOf(p) || p.members[n.id].Restricted
	tcpAccept := in && network == "tcp"
	if tcpAccept {
		ep = netip.AddrPortFrom(ep.Addr(), 0)
	}
	key := Endpoint{Network: network, Address: ep}
	allowed, denied := false, false
	for _, a := range p.endpointOwners[key] {
		if a == n.id {
			continue
		}
		mode := n.peerPathModeLocked(a)
		if !mode.allowsDirect() {
			denied = true
		} else {
			allowed = true
		}
	}
	if allowed || denied {
		return allowed && (tcpAccept || !denied)
	}
	if restricted {
		return false
	}
	for a, until := range n.introduced[key] {
		mode := n.peerPathModeLocked(a)
		if time.Now().Before(until) && !mode.allowsDirect() {
			return false
		}
	}
	return true
}
