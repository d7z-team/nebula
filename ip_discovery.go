package waysplice

import (
	"context"
	"net/netip"
	"slices"
)

const maxPendingLookups = 8

type pendingLookup struct {
	cancel  context.CancelFunc
	packets []*outboundPacket
}

func (p *IPPort) queueForDiscoveryLocked(cfg *topologyView, ip innerPacket, b []byte) error {
	n := p.node
	if !n.ready(cfg) {
		return ErrPathPolicy
	}
	q := p.pending[ip.destination]
	if p.stats.Queued >= maxPortQueue || q == nil && len(p.pending) >= maxPendingLookups || q != nil && len(q.packets) >= maxTargetQueue {
		p.stats.RejectedOutbound++
		p.stats.LastDrop = ErrQueueFull.Error()
		return ErrQueueFull
	}
	if q == nil {
		ctx, cancel := context.WithCancel(n.ctx)
		q = &pendingLookup{cancel: cancel}
		if p.pending == nil {
			p.pending = make(map[netip.Addr]*pendingLookup)
		}
		p.pending[ip.destination] = q
		via := cfg.importRoute(ip.destination).Via
		n.wg.Go(func() { p.discover(ctx, ip.destination, via, q) })
	}
	q.packets = append(q.packets, &outboundPacket{innerPacket: ip, data: slices.Clone(b)})
	p.stats.Queued++
	return nil
}

func (p *IPPort) discover(ctx context.Context, addr, via netip.Addr, q *pendingLookup) {
	defer q.cancel()
	n := p.node
	var id PeerID
	var err error
	primary := n.Cluster().ValidPrimary(addr)
	if via.IsValid() {
		// Discover the configured gateway even when many other sites cover addr.
		_, err = n.awaitResolution(ctx, via, n.exchangeDeadline(ctx))
	} else if primary {
		id, err = n.resolvePrimary(ctx, addr)
	} else {
		// Look beyond a cached default or single VIP replica on a cold flow.
		_, err = n.RefreshIP(ctx, addr)
	}
	p.mu.Lock()
	if p.pending[addr] != q {
		p.mu.Unlock()
		return
	}
	delete(p.pending, addr)
	p.stats.Queued -= len(q.packets)
	n.mu.Lock()
	if primary && err == nil && (id == n.id || n.ownerLocked(addr) != id) {
		err = ErrPeerUnavailable
	}
	cfg := n.policy.Load()
	var failures []TransmitResult
	for _, b := range q.packets {
		failure := err
		if !primary {
			id, _ = p.resolveGatewayLocked(b.innerPacket, b.data, true)
			if id != (PeerID{}) {
				failure = nil
			} else if failure == nil {
				failure = ErrPeerUnavailable
			}
		}
		if failure == nil {
			failure = p.checkSourceLocked(cfg, b.source)
		}
		if failure == nil {
			var target *ipQueue
			target, failure = p.peerQueueLocked(cfg, id, b.innerPacket)
			if failure == nil {
				target.packets = append(target.packets, b)
				p.stats.Queued++
				continue
			}
		}
		p.stats.RejectedOutbound++
		p.stats.LastDrop = failure.Error()
		if p.opts.ObserveTransmit != nil {
			failures = append(failures, TransmitResult{Peer: id, Source: b.source, Destination: addr, Err: failure})
		}
	}
	n.mu.Unlock()
	p.mu.Unlock()
	for _, r := range failures {
		p.opts.ObserveTransmit(r)
	}
}
