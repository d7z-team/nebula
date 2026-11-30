package waysplice

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

var ErrInvalidPacketAddress = errors.New("invalid inner IP packet")

type innerPacket struct {
	source      netip.Addr
	destination netip.Addr
}

func parseInnerPacket(packet []byte) (innerPacket, error) {
	if len(packet) == 0 || len(packet) > MaxIPPacketSize {
		return innerPacket{}, ErrInvalidPacketAddress
	}
	var ip innerPacket
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return innerPacket{}, ErrInvalidPacketAddress
		}
		headerLen := int(packet[0]&0x0f) * 4
		if headerLen < 20 || len(packet) < headerLen || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return innerPacket{}, ErrInvalidPacketAddress
		}
		ip.source, _ = netip.AddrFromSlice(packet[12:16])
		ip.destination, _ = netip.AddrFromSlice(packet[16:20])
	case 6:
		if len(packet) < 40 || 40+int(binary.BigEndian.Uint16(packet[4:6])) != len(packet) {
			return innerPacket{}, ErrInvalidPacketAddress
		}
		ip.source, _ = netip.AddrFromSlice(packet[8:24])
		ip.destination, _ = netip.AddrFromSlice(packet[24:40])
	default:
		return innerPacket{}, ErrInvalidPacketAddress
	}
	if !isTunnelUnicast(ip.source) || (!isTunnelUnicast(ip.destination) && !validGroup(ip.destination) && ip.destination != limitedBroadcast) {
		return ip, ErrInvalidPacketAddress
	}
	return ip, nil
}

func isTunnelUnicast(addr netip.Addr) bool {
	return !addr.Is4In6() && (addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast())
}

func (n *Node) unicastNextHopLocked(via PeerID, dst netip.Addr) (PeerID, error) {
	s := n.policy.Load()
	if via != (PeerID{}) {
		_, configured := s.members[via]
		if owner := n.ownerLocked(dst); owner == via {
			return via, nil
		}
		if !configured && n.peers[via] == nil && !time.Now().Before(n.discovered[via].authorizedUntil) {
			return PeerID{}, ErrPeerUnavailable
		}
		if !n.allowsDestinationLocked(n.id, via, dst, nil) {
			return PeerID{}, ErrAddressUnauthorized
		}
		return via, nil
	}
	if owner := n.ownerLocked(dst); owner != (PeerID{}) {
		return owner, nil
	}
	if s.cluster.Subnet(dst).IsValid() && !s.cluster.InAnycastPool(dst) {
		return PeerID{}, ErrPeerUnavailable
	}
	return PeerID{}, ErrNextHopRequired
}

// allowsAddress intersects the member's topology grants with its handshake
// certificate when supplied. Admission to the session already binds the full ID.
func (s *topologyView) allowsAddress(peer PeerID, addr netip.Addr, cert *pki.Identity) bool {
	if owner, ok := s.owners[addr]; ok {
		return owner == peer && (cert == nil || addr == cert.IPv4 || addr == cert.IPv6)
	}
	if cert != nil && (addr == cert.IPv4 || addr == cert.IPv6) {
		return s.acceptsIdentity(*cert)
	}
	member := s.members[peer]
	if s.cluster.InAnycastPool(addr) {
		return slices.Contains(member.AnycastIPs, addr) && (cert == nil || slices.Contains(cert.AnycastIPs, addr))
	}
	if s.cluster.Subnet(addr).IsValid() || !isTunnelUnicast(addr) {
		return false
	}
	contains := func(p netip.Prefix) bool { return p.Contains(addr) }
	return slices.ContainsFunc(member.RoutedPrefixes, contains) && (cert == nil || slices.ContainsFunc(cert.RoutedPrefixes, contains))
}

func (n *Node) allowsAddressLocked(peer PeerID, addr netip.Addr, cert *pki.Identity) bool {
	p := n.policy.Load()
	if p.allowsAddress(peer, addr, cert) {
		return true
	}
	if !n.importsAddressLocked(peer, addr) {
		return false
	}
	return cert == nil || slices.Contains(cert.AnycastIPs, addr) || !p.cluster.InAnycastPool(addr) && longestPrefix(addr, cert.RoutedPrefixes).IsValid()
}

func (n *Node) allowsDestinationLocked(from, to PeerID, dst netip.Addr, cert *pki.Identity) bool {
	cfg := n.policy.Load()
	if peers, group, err := cfg.groupRecipients(dst); group {
		if err != nil || from == to {
			return false
		}
		if _, subscribed := slices.BinarySearchFunc(peers, to, comparePeer); subscribed || !cfg.automatic {
			return subscribed
		}
		intro := n.discovered[to]
		return intro.subscribesToGroup(dst, n.peerPathOverrides[to], time.Now())
	}
	if from == n.id {
		if via := cfg.importRoute(dst).Via; via.IsValid() {
			return to != (PeerID{}) && n.pinnedGatewayLocked(via, dst) == to && (cert == nil || longestPrefix(dst, cert.RoutedPrefixes).IsValid())
		}
	}
	return n.allowsAddressLocked(to, dst, cert)
}

// authorizedBy checks a queued packet against the current topology.
func (ip innerPacket) authorizedBy(n *Node, from, to PeerID) bool {
	return n.allowsAddressLocked(from, ip.source, nil) && (n.ownerLocked(ip.destination) == to || n.allowsDestinationLocked(from, to, ip.destination, nil))
}

// authorizedOn also checks the grants carried by the actual session credentials.
func (ip innerPacket) authorizedOn(n *Node, from, to pki.Identity) bool {
	return n.allowsAddressLocked(from.ID, ip.source, &from) && n.allowsDestinationLocked(from.ID, to.ID, ip.destination, &to)
}
