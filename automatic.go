package waysplice

import (
	"encoding/binary"
	"hash/maphash"
	"maps"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// Imported routes and active VIPs are always limited by the publisher's signed
// introduction as well as the credentials on the actual data session.
func (intro *learnedIntroduction) importedPrefix(p *topologyView, dst netip.Addr, mode PathMode, now time.Time) netip.Prefix {
	if !intro.active(mode, now) {
		return netip.Prefix{}
	}
	if p.cluster.InAnycastPool(dst) {
		if slices.Contains(intro.AnycastIPs, dst) {
			return netip.PrefixFrom(dst, dst.BitLen())
		}
		return netip.Prefix{}
	}
	if !isTunnelUnicast(dst) || p.cluster.Subnet(dst).IsValid() {
		return netip.Prefix{}
	}
	best := longestPrefix(dst, intro.RoutedPrefixes)
	if !best.IsValid() {
		return best
	}
	for _, r := range p.accept {
		if r.Prefix.Bits() <= best.Bits() && r.Prefix.Contains(best.Addr()) {
			return best
		}
	}
	// A pinned import may select a subnet of this gateway's advertisement.
	if r := p.importRoute(dst); r.Via.IsValid() && (r.Via == intro.IPv4 || r.Via == intro.IPv6) {
		return r.Prefix
	}
	return netip.Prefix{}
}

func (n *Node) importsAddressLocked(peer PeerID, addr netip.Addr) bool {
	p := n.policy.Load()
	if !p.automatic {
		return false
	}
	intro := n.discovered[peer]
	return intro.importedPrefix(p, addr, n.peerPathOverrides[peer], time.Now()).IsValid()
}

// groupRecipients has already classified dst and checked the local group policy.
func (intro *learnedIntroduction) subscribesToGroup(dst netip.Addr, mode PathMode, now time.Time) bool {
	if !intro.active(mode, now) {
		return false
	}
	if !dst.IsMulticast() || dst == allHosts || dst == allNodes {
		return true
	}
	return (dst.Is4() || dst.As16()[1]&15 != 1) && slices.Contains(intro.MulticastGroups, dst)
}

// LocalAnycastIPs returns this node's enabled service addresses covered by its grant.
func (n *Node) LocalAnycastIPs() []netip.Addr {
	return n.policy.Load().members[n.id].authorizedVIPs(n.cred.Load().identity)
}

func (m Member) authorizedVIPs(id pki.Identity) []netip.Addr {
	var out []netip.Addr
	for _, vip := range m.AnycastIPs {
		if slices.Contains(id.AnycastIPs, vip) {
			out = append(out, vip)
		}
	}
	return out
}

// DownstreamGateway reports the matching local rule and a currently eligible
// advertised gateway. A zero peer means no gateway is known. It performs no network I/O.
func (n *Node) DownstreamGateway(dst netip.Addr) (ImportedRoute, PeerID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	rule := n.policy.Load().importRoute(dst)
	if !rule.Prefix.IsValid() {
		return rule, PeerID{}
	}
	if rule.Via.IsValid() {
		return rule, n.pinnedGatewayLocked(rule.Via, dst)
	}
	id, _ := n.selectGatewayLocked(dst, flowKey{})
	return rule, id
}

func (n *Node) pinnedGatewayLocked(via, dst netip.Addr) PeerID {
	peer := n.discoveredOwners[via]
	intro := n.discovered[peer]
	now := time.Now()
	if (intro.IPv4 == via || intro.IPv6 == via) && intro.active(n.peerPathOverrides[peer], now) &&
		!now.Before(intro.retryAfter) && longestPrefix(dst, intro.RoutedPrefixes).IsValid() {
		return peer
	}
	return PeerID{}
}

type flowKey struct {
	source, destination netip.Addr
	ports               uint32
	protocol            byte
}

func packetFlow(ip innerPacket, b []byte) flowKey {
	key := flowKey{source: ip.source, destination: ip.destination}
	offset := 40
	if ip.source.Is4() {
		offset = int(b[0]&15) * 4
		key.protocol = b[9]
		if binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			return key
		}
	} else {
		key.protocol = b[6]
		// Skip the standard length-encoded IPv6 extension headers. Fragments
		// share an address/protocol binding, including the first fragment.
		for key.protocol == 0 || key.protocol == 43 || key.protocol == 60 {
			if len(b) < offset+2 {
				return key
			}
			next, length := b[offset], (int(b[offset+1])+1)*8
			offset += length
			key.protocol = next
		}
	}
	if (key.protocol == 6 || key.protocol == 17) && len(b) >= offset+4 {
		key.ports = binary.BigEndian.Uint32(b[offset:])
	}
	return key
}

var routeSeed = maphash.MakeSeed()

func (n *Node) selectGatewayLocked(dst netip.Addr, key flowKey) (PeerID, int) {
	var best PeerID
	bits := -1
	var rank uint64
	cfg, now := n.policy.Load(), time.Now()
	for peer, intro := range n.discovered {
		if now.Before(intro.retryAfter) {
			continue
		}
		p := intro.importedPrefix(cfg, dst, n.peerPathOverrides[peer], now)
		if !p.IsValid() || p.Bits() < bits {
			continue
		}
		h := maphash.Comparable(routeSeed, struct {
			Flow flowKey
			Peer PeerID
		}{key, peer})
		if p.Bits() > bits || h > rank {
			best, bits, rank = peer, p.Bits(), h
		}
	}
	return best, bits
}

const flowIdleTimeout = 5 * time.Minute

type flowBinding struct {
	peer  PeerID
	until time.Time
}

// Called with both port and node locks. A miss starts one bounded lookup per
// destination. After that lookup, the best available covering prefix is usable.
func (p *IPPort) resolveGatewayLocked(ip innerPacket, b []byte, lookupComplete bool) (PeerID, error) {
	n := p.node
	cfg := n.policy.Load()
	rule := cfg.importRoute(ip.destination)
	vip := cfg.cluster.ValidAnycast(ip.destination)
	downstream := rule.Prefix.IsValid()
	if !cfg.automatic || !vip && !downstream {
		return PeerID{}, ErrNextHopRequired
	}
	if rule.Via.IsValid() {
		if peer := n.pinnedGatewayLocked(rule.Via, ip.destination); peer != (PeerID{}) {
			return peer, nil
		}
		return PeerID{}, ErrPeerUnavailable
	}
	key := packetFlow(ip, b)
	now := time.Now()
	if pin := p.flows[key]; now.Before(pin.until) {
		intro := n.discovered[pin.peer]
		if !now.Before(intro.retryAfter) && intro.importedPrefix(cfg, ip.destination, n.peerPathOverrides[pin.peer], now).IsValid() {
			pin.until = now.Add(flowIdleTimeout)
			p.flows[key] = pin
			return pin.peer, nil
		}
	}
	peer, bits := n.selectGatewayLocked(ip.destination, key)
	if peer == (PeerID{}) {
		return PeerID{}, ErrPeerUnavailable
	}
	if lookupComplete {
		if p.lookupUntil == nil {
			p.lookupUntil = make(map[netip.Addr]time.Time)
		}
		if _, known := p.lookupUntil[ip.destination]; known || len(p.lookupUntil) < maxPortQueue {
			p.lookupUntil[ip.destination] = now.Add(introductionLifetime)
		}
	} else if !now.Before(p.lookupUntil[ip.destination]) && (vip || bits < rule.Prefix.Bits() || bits == 0) {
		return PeerID{}, ErrPeerUnavailable
	}
	p.rememberFlowLocked(key, peer, now)
	return peer, nil
}

// Both outgoing selections and replies arriving through a gateway use the same
// bounded flow table. A busy port keeps previously admitted flow bindings.
func (p *IPPort) rememberFlowLocked(key flowKey, peer PeerID, now time.Time) {
	if p.flows == nil {
		p.flows = make(map[flowKey]flowBinding)
	}
	if !now.Before(p.flowSweep) {
		maps.DeleteFunc(p.lookupUntil, func(_ netip.Addr, until time.Time) bool { return !now.Before(until) })
		maps.DeleteFunc(p.flows, func(_ flowKey, v flowBinding) bool { return !now.Before(v.until) })
		p.flowSweep = now.Add(time.Minute)
	}
	if _, exists := p.flows[key]; exists || len(p.flows) < 8192 {
		p.flows[key] = flowBinding{peer, now.Add(flowIdleTimeout)}
	}
}
