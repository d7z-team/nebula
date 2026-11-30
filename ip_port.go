package waysplice

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// MaxIPPacketSize is the largest inner packet accepted by a node, in bytes.
const MaxIPPacketSize = 65535

const (
	maxPortQueue   = 512
	maxTargetQueue = 64
)

// PortStats holds counters for this attachment. Queued excludes in-flight packets.
type PortStats struct {
	ReceivedPackets, ReceivedBytes    uint64
	SentPackets, SentBytes            uint64
	RejectedInbound, RejectedOutbound uint64
	Queued                            int
	LastDrop                          string
}

// TransmitResult describes a dequeued packet's local submission attempt.
// A nil Err means the local transport accepted the packet. Transport identifies
// the submission path ("udp", "tcp", or "relay"), including when its receive
// limit is too small. An attempt that ends while dialing or waiting for
// bandwidth can report an empty Transport. Peer is zero if discovery failed.
// Use errors.Is on Err to distinguish an unavailable peer, an instance conflict,
// a path denial, or an unauthorized address.
type TransmitResult struct {
	Peer                PeerID
	Source, Destination netip.Addr
	Transport           string
	// Endpoint reports the remote address observed on a direct transport.
	Endpoint netip.AddrPort
	// Circuit contains both endpoints and the intermediate members on a relay.
	Circuit []PeerID
	Err     error
}

// IPPortOptions attaches host callbacks. They run without node or port locks
// and may overlap. Call Node.Close outside receive and transmit callbacks.
type IPPortOptions struct {
	// Deliver receives a complete packet and its authenticated end-to-end sender.
	Deliver func(from PeerID, packet []byte)
	// ResolveNextHop chooses a member synchronously for a VIP or downstream
	// destination when WriteIP has no explicit next hop. The packet is read-only
	// for the duration of the call. Return ErrNextHopRequired to use automatic
	// discovery when enabled. Any other error is returned to the writer.
	ResolveNextHop func(destination netip.Addr, packet []byte) (PeerID, error)
	// ObserveTransmit receives the result of each dequeued attempt. Stats counts
	// queue overflow and policy drops while waiting. Keep the callback brief.
	ObserveTransmit func(TransmitResult)
}

type outboundPacket struct {
	innerPacket
	data []byte
}

type ipQueue struct {
	instance InstanceID // Protected by Node.mu; bound once the destination run is known.
	packets  []*outboundPacket
	current  ipSubmission
}

// bindInstance pins the queue to the first known run. An unknown destination
// leaves the existing binding in place while the peer is disconnected.
func (q *ipQueue) bindInstance(instance InstanceID) bool {
	if instance == (InstanceID{}) {
		return true
	}
	if q.instance == (InstanceID{}) {
		q.instance = instance
	}
	return q.instance == instance
}

type ipSubmission struct {
	*outboundPacket
	stop context.CancelCauseFunc
	path *session // Selected under Node.mu, including while waiting for bandwidth.
}

// IPPort delivers complete IPv4 and IPv6 packets for one attachment.
type IPPort struct {
	node        *Node
	opts        IPPortOptions
	mu          sync.Mutex
	closed      bool
	pending     map[netip.Addr]*pendingLookup
	queues      map[PeerID]*ipQueue
	flows       map[flowKey]flowBinding
	flowSweep   time.Time
	lookupUntil map[netip.Addr]time.Time
	stats       PortStats
}

// OpenIPPort attaches the sole IP receiver, including before Start.
func (n *Node) OpenIPPort(opts IPPortOptions) (*IPPort, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == closed {
		return nil, ErrNodeClosed
	}
	if n.port != nil || opts.Deliver == nil {
		return nil, errors.New("IP receiver already attached or nil")
	}
	p := &IPPort{node: n, opts: opts, queues: make(map[PeerID]*ipQueue)}
	n.port = p
	return p, nil
}

// Close detaches this receiver and discards pending sends.
func (p *IPPort) Close() {
	p.mu.Lock()
	p.closed = true
	p.flows = nil
	p.lookupUntil = nil
	for addr, q := range p.pending {
		q.cancel()
		p.stats.Queued -= len(q.packets)
		delete(p.pending, addr)
	}
	for peer := range p.queues {
		p.discardQueueLocked(peer, nil)
	}
	p.mu.Unlock()
	n := p.node
	n.mu.Lock()
	if n.port == p {
		n.port = nil
	}
	n.mu.Unlock()
}

// ClearPending discards the member's backlog and cancels its in-flight packet.
// The returned count excludes the in-flight packet.
func (p *IPPort) ClearPending(peer PeerID) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.discardQueueLocked(peer, nil)
}

func (p *IPPort) discardQueueLocked(peer PeerID, cause error) int {
	q := p.queues[peer]
	if q == nil {
		return 0
	}
	if q.current.stop != nil {
		q.current.stop(cause)
	}
	delete(p.queues, peer)
	count := len(q.packets)
	q.packets = nil
	p.stats.Queued -= count
	return count
}

// syncInstanceQueue binds a cold queue on first admission and drops work for
// a displaced or suspended run without affecting other peers.
func (p *IPPort) syncInstanceQueue(peer PeerID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.queues[peer] == nil {
		return
	}
	p.node.mu.Lock()
	defer p.node.mu.Unlock()
	p.reconcileQueueLocked(peer)
}

// reconcileQueueLocked discards stale work and returns the current admission
// for new packets. The caller holds the port and node locks, in that order.
func (p *IPPort) reconcileQueueLocked(peer PeerID) (instance InstanceID, suspended bool) {
	instance, suspended = p.node.deliveryInstanceLocked(peer)
	if q := p.queues[peer]; q != nil && (suspended || !q.bindInstance(instance)) {
		p.stats.RejectedOutbound += uint64(p.discardQueueLocked(peer, ErrInstanceConflict))
		p.stats.LastDrop = ErrInstanceConflict.Error()
	}
	return instance, suspended
}

// Stats returns a snapshot of this attachment's queues and traffic.
func (p *IPPort) Stats() PortStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats
}

// WriteIP queues a copy for the specified member. With a zero next hop, primary
// addresses are discovered on demand and groups resolve locally. VIPs and
// downstream destinations use ResolveNextHop or automatic route discovery. Group
// delivery can succeed for a subset when queues fill.
// A packet exceeding the selected peer's receive limit reports ErrPacketTooLarge
// through ObserveTransmit when dequeued.
func (p *IPPort) WriteIP(via PeerID, b []byte) error {
	if len(b) > p.node.o.MaxIPSize {
		return ErrPacketTooLarge
	}
	ip, err := parseInnerPacket(b)
	if err != nil {
		return err
	}
	err = p.enqueue(via, ip, b, p.opts.ResolveNextHop == nil)
	if err != ErrNextHopRequired || p.opts.ResolveNextHop == nil {
		return err
	}
	via, err = p.opts.ResolveNextHop(ip.destination, b)
	if errors.Is(err, ErrNextHopRequired) && p.node.policy.Load().automatic {
		return p.enqueue(PeerID{}, ip, b, true)
	}
	if err != nil {
		return err
	}
	if via == (PeerID{}) {
		return ErrNextHopRequired
	}
	// A callback may have installed a new topology or closed this port.
	return p.enqueue(via, ip, b, false)
}

// checkSourceLocked validates the sending attachment and the current source grant.
func (p *IPPort) checkSourceLocked(cfg *topologyView, src netip.Addr) error {
	n := p.node
	if err := n.state.runningError(); err != nil {
		return err
	}
	if p.closed {
		return ErrPortClosed
	}
	if !n.memberOf(cfg) {
		return ErrPathPolicy
	}
	if !cfg.allowsAddress(n.id, src, nil) {
		return ErrAddressUnauthorized
	}
	return nil
}

func (p *IPPort) enqueue(via PeerID, ip innerPacket, b []byte, allowAutomatic bool) error {
	n := p.node
	p.mu.Lock()
	defer p.mu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	cfg := n.policy.Load()
	if err := p.checkSourceLocked(cfg, ip.source); err != nil {
		return err
	}
	peers, group, err := cfg.groupRecipients(ip.destination)
	if err != nil {
		return err
	}
	if group {
		if via != (PeerID{}) {
			return ErrAddressUnauthorized
		}
		if cfg.automatic {
			configured := peers
			peers = slices.Clone(peers)
			now := time.Now()
			for id, intro := range n.discovered {
				if _, known := slices.BinarySearchFunc(configured, id, comparePeer); !known && intro.subscribesToGroup(ip.destination, n.peerPathOverrides[id], now) {
					peers = append(peers, id)
				}
			}
		}
	} else {
		peer, err := n.unicastNextHopLocked(via, ip.destination)
		if via == (PeerID{}) {
			if err == ErrNextHopRequired && !allowAutomatic {
				// The host resolves this packet even if a lookup is in flight.
				return err
			}
			if p.pending[ip.destination] != nil || err == ErrPeerUnavailable && cfg.cluster.ValidPrimary(ip.destination) {
				return p.queueForDiscoveryLocked(cfg, ip, b)
			}
			if err == ErrNextHopRequired {
				peer, err = p.resolveGatewayLocked(ip, b, false)
				if err == ErrPeerUnavailable {
					return p.queueForDiscoveryLocked(cfg, ip, b)
				}
			}
		}
		if err != nil {
			return err
		}
		peers = []PeerID{peer}
	}
	var packet *outboundPacket
	full, denied, conflict := false, false, false
	for _, peer := range peers {
		if peer == n.id {
			continue
		}
		q, err := p.peerQueueLocked(cfg, peer, ip)
		switch err {
		case ErrPathPolicy:
			denied = true
			continue
		case ErrInstanceConflict:
			conflict = true
			continue
		case ErrQueueFull:
			p.stats.RejectedOutbound++
			p.stats.LastDrop = err.Error()
			full = true
			continue
		}
		if packet == nil {
			packet = &outboundPacket{innerPacket: ip, data: slices.Clone(b)}
		}
		q.packets = append(q.packets, packet)
		p.stats.Queued++
	}
	switch {
	case packet != nil:
		return nil
	case conflict:
		return ErrInstanceConflict
	case full:
		return ErrQueueFull
	case denied:
		return ErrPathPolicy
	case group:
		return nil
	default:
		return ErrPeerUnavailable
	}
}

// peerQueueLocked admits a packet to the same per-peer queue for direct writes
// and completed address lookups. The caller holds both port and node locks.
func (p *IPPort) peerQueueLocked(cfg *topologyView, peer PeerID, ip innerPacket) (*ipQueue, error) {
	n := p.node
	if n.peerPathModeLocked(peer) == Blocked || !n.ready(cfg) && n.preferredSessionLocked(n.peers[peer], false, &ip) == nil {
		return nil, ErrPathPolicy
	}
	instance, suspended := p.reconcileQueueLocked(peer)
	if suspended {
		return nil, ErrInstanceConflict
	}
	q := p.queues[peer]
	if p.stats.Queued >= maxPortQueue || q == nil && len(p.queues) >= maxPortQueue || q != nil && len(q.packets) >= maxTargetQueue {
		return nil, ErrQueueFull
	}
	if q == nil {
		q = &ipQueue{instance: instance}
		p.queues[peer] = q
		n.wg.Go(func() { p.drain(peer, q) })
	}
	return q, nil
}

func (n *Node) receiveIP(s *session, b []byte) {
	ip, err := parseInnerPacket(b)
	n.mu.Lock()
	port := n.port
	if len(b) > n.o.MaxIPSize {
		err = ErrPacketTooLarge
	}
	if err == nil && (!n.usableLocked(s) || !ip.authorizedOn(n, s.remoteIdentity, s.localIdentity)) {
		err = ErrAddressUnauthorized
	}
	pinReply := err == nil && ip.source != s.remoteIdentity.IPv4 && ip.source != s.remoteIdentity.IPv6 &&
		!n.policy.Load().importRoute(ip.source).Via.IsValid() && n.importsAddressLocked(s.peer, ip.source)
	n.mu.Unlock()
	if port == nil {
		return
	}
	if err == nil && n.o.InboundPolicy != nil {
		if !n.o.InboundPolicy(s.peer, ip.source, ip.destination) {
			err = ErrPathPolicy
		} else {
			// A host callback may revalidate the node before returning.
			n.mu.Lock()
			if !n.usableLocked(s) || !ip.authorizedOn(n, s.remoteIdentity, s.localIdentity) {
				err = ErrAddressUnauthorized
			}
			n.mu.Unlock()
		}
	}
	if err != nil {
		port.rejectInbound(err)
		return
	}
	port.mu.Lock()
	if port.closed {
		port.mu.Unlock()
		return
	}
	if pinReply {
		key := packetFlow(ip, b)
		key.source, key.destination = key.destination, key.source
		key.ports = key.ports>>16 | key.ports<<16
		now := time.Now()
		// Preserve an active binding when another gateway sends the same flow.
		if pin := port.flows[key]; pin.peer == s.peer || !now.Before(pin.until) {
			port.rememberFlowLocked(key, s.peer, now)
		}
	}
	port.stats.ReceivedPackets++
	port.stats.ReceivedBytes += uint64(len(b))
	port.mu.Unlock()
	port.opts.Deliver(s.peer, b)
}

func (p *IPPort) rejectInbound(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.stats.RejectedInbound++
		p.stats.LastDrop = err.Error()
	}
}
