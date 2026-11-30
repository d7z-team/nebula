package waysplice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// A peer dial wakes waiters on registration and on completion. Node.mu guards both fields.
type peerAttempt struct {
	changed chan struct{}
	err     error
}

type endpointAttempt struct {
	done    chan struct{}
	err     error
	session *session
}

type endpointDialKey struct {
	peer     PeerID
	endpoint Endpoint
}

// Canaries can skip this candidate without spending their network attempt.
var errOutboundEndpointDenied = fmt.Errorf("%w: outbound endpoint denied", ErrPathPolicy)

// ConnectPeer waits for an authenticated path in either direction to the member
// owning either overlay address, discovering an unknown primary through existing neighbors.
// A canceled context cannot start a new dial. Once started, a dial belongs
// to the node. Canceling ctx ends only this caller's wait.
func (n *Node) ConnectPeer(ctx context.Context, address netip.Addr) error {
	peer, err := n.resolvePrimary(ctx, address)
	if err != nil {
		return err
	}
	return n.connectPeer(ctx, peer, nil)
}

// ConnectPeerID waits for a path to the specified public-key identity.
// Pass IPMatch.Peer to keep that identity across topology updates.
// It shares in-flight attempts with ConnectPeer.
func (n *Node) ConnectPeerID(ctx context.Context, peer PeerID) error {
	return n.connectPeer(ctx, peer, nil)
}

// ConnectEndpoint connects to a physical TCP or UDP endpoint and returns the
// authenticated member on the registered direct path. The peer must be known
// through topology, TrustedEntrypoints or an authorized introduction, unless ep
// is explicitly listed in Auth.TrustedEndpoints.
// Concurrent callers share the node's bounded dial. Canceling ctx ends the
// caller's wait. If AllowOutboundEndpoint denies the endpoint, the returned
// error matches ErrPathPolicy.
func (n *Node) ConnectEndpoint(ctx context.Context, ep Endpoint) (PeerID, error) {
	s, err := n.dialEndpoint(ctx, PeerID{}, ep, true)
	if err != nil {
		return PeerID{}, fmt.Errorf("connect %s %s: %w", ep.Network, ep.Address, err)
	}
	return s.peer, nil
}

// ConnectPeerEndpoint connects to a physical address with the specified TLS peer pin.
// Its identity must be approved by topology, TrustedEntrypoints or an authorized introduction.
func (n *Node) ConnectPeerEndpoint(ctx context.Context, peer PeerID, ep Endpoint) error {
	if peer == (PeerID{}) {
		return errors.New("peer identity required")
	}
	_, err := n.dialEndpoint(ctx, peer, ep, true)
	return err
}

func (n *Node) connectPeer(ctx context.Context, peer PeerID, slots chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if peer == (PeerID{}) || peer == n.id {
		return ErrPeerUnavailable
	}
	var a *peerAttempt
	var reserved chan struct{}
	var retried bool
	for {
		var acquire chan struct{}
		var changed <-chan struct{}
		var err error
		n.mu.Lock()
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case n.state != running:
			err = n.state.runningError()
		case n.peerPathModeLocked(peer) == Blocked:
			err = ErrPathPolicy
		case n.preferredSessionLocked(n.peers[peer], false, nil) != nil:
			// A registered path in either direction satisfies the caller.
		case a != nil && a.changed == nil:
			// The attempt can finish successfully after its registered path was
			// withdrawn. Allow one fresh attempt under the current policy.
			if a.err == nil && !retried {
				retried = true
				a = nil
				n.mu.Unlock()
				continue
			}
			err = a.err
			if err == nil {
				err = ErrPeerUnavailable
			}
		case a == nil && slots != nil && reserved == nil && n.attempts[peer] == nil:
			acquire = slots
			if n.pathRegistered == nil {
				n.pathRegistered = make(chan struct{})
			}
			changed = n.pathRegistered
		default:
			if a == nil {
				a = n.startDialLocked(peer, reserved)
				reserved = nil
			}
			changed = a.changed
		}
		n.mu.Unlock()
		if changed == nil {
			if reserved != nil {
				<-reserved
			}
			return err
		}
		select {
		case acquire <- struct{}{}:
			reserved = acquire
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-n.ctx.Done():
			return ErrNodeClosed
		}
	}
}

// startDialLocked owns the reserved slot, if any, until the shared dial ends.
func (n *Node) startDialLocked(peer PeerID, reserved chan struct{}) *peerAttempt {
	if a := n.attempts[peer]; a != nil {
		if reserved != nil {
			<-reserved
		}
		return a
	}
	a := &peerAttempt{changed: make(chan struct{})}
	n.attempts[peer] = a
	n.wg.Go(func() {
		err := n.establishPath(peer)
		n.mu.Lock()
		defer n.mu.Unlock()
		a.err = err
		if err != nil && n.preferredSessionLocked(n.peers[peer], false, nil) == nil {
			n.lastConnectError = err.Error()
			if intro, ok := n.discovered[peer]; ok && n.policy.Load().automatic {
				intro.retryAfter = time.Now().Add(n.o.DialTimeout)
				n.discovered[peer] = intro
			}
		}
		delete(n.attempts, peer)
		close(a.changed)
		a.changed = nil
		if reserved != nil {
			<-reserved
		}
	})
	return a
}

func (n *Node) establishPath(peer PeerID) error {
	n.mu.Lock()
	mode := n.peerPathModeLocked(peer)
	n.mu.Unlock()
	var directErr, relayErr error
	if mode.allowsDirect() {
		_, directErr = n.dialDirect(n.ctx, peer)
		if directErr == nil {
			return nil
		}
		n.mu.Lock()
		mode = n.peerPathModeLocked(peer)
		connected := n.preferredSessionLocked(n.peers[peer], false, nil) != nil
		n.mu.Unlock()
		if connected {
			return nil
		}
	}
	if mode == Blocked {
		return ErrPathPolicy
	}
	if mode.allowsRelay() {
		relayErr = n.dialRelay(peer, maxCircuitAttempts)
		if relayErr == nil || n.preferredSession(peer, false) != nil {
			return nil
		}
	}
	return errors.Join(ErrPeerUnavailable, directErr, relayErr)
}

func (n *Node) dialDirect(ctx context.Context, peer PeerID) (*session, error) {
	n.mu.Lock()
	eps := n.endpointsLocked(peer)
	mode := n.peerPathModeLocked(peer)
	n.mu.Unlock()
	if !mode.allowsDirect() {
		return nil, ErrPathPolicy
	}
	var last error
	tried := make(map[Endpoint]bool)
	for pass := 0; pass < 2; pass++ {
		var udp, tcp []Endpoint
		for _, e := range eps {
			if tried[e] {
				continue
			}
			tried[e] = true
			if e.Network == "udp" {
				udp = append(udp, e)
			} else {
				tcp = append(tcp, e)
			}
		}
		if len(udp)+len(tcp) > 0 {
			var s *session
			s, last = n.dialCandidates(ctx, peer, udp, tcp)
			if s != nil {
				return s, nil
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s := n.preferredSession(peer, true); s != nil {
			return s, nil
		}
		if pass == 0 {
			if n.rendezvous(ctx, peer) {
				// Both peers have had a chance to open their UDP filters.
				maps.DeleteFunc(tried, func(e Endpoint, _ bool) bool { return e.Network == "udp" })
			}
			n.mu.Lock()
			eps = n.endpointsLocked(peer)
			n.mu.Unlock()
		}
	}
	return nil, errors.Join(ErrPeerUnavailable, last)
}

// Each transport tries its endpoints in order. Start TCP when UDP exhausts its
// list or when the first UDP handshake is still pending after a short delay.
func (n *Node) dialCandidates(ctx context.Context, peer PeerID, udp, tcp []Endpoint) (*session, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dial := func(endpoints []Endpoint) (*session, error) {
		var last error
		for _, ep := range endpoints {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			s, err := n.dialEndpoint(ctx, peer, ep, false)
			if err != nil {
				s = n.preferredSession(peer, true)
			}
			if s != nil {
				cancel()
				return s, nil
			}
			last = err
		}
		return nil, last
	}
	if len(udp) == 0 {
		return dial(tcp)
	}
	if len(tcp) == 0 {
		return dial(udp)
	}

	udpDone := make(chan struct{})
	var backup *session
	var backupErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		timer := time.NewTimer(min(250*time.Millisecond, n.o.DialTimeout/2))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-udpDone:
		case <-timer.C:
		}
		backup, backupErr = dial(tcp)
	})
	s, err := dial(udp)
	close(udpDone)
	wg.Wait()
	if s != nil {
		return s, nil
	}
	if backup != nil {
		return backup, nil
	}
	return nil, errors.Join(err, backupErr)
}

func (n *Node) allowOutbound(e Endpoint) bool {
	allow := n.o.Transport.AllowOutboundEndpoint
	return allow == nil || allow(e)
}

func (n *Node) dialEndpoint(ctx context.Context, peer PeerID, e Endpoint, nodeOwned bool) (*session, error) {
	key := endpointDialKey{peer, e}
	byEndpoint := peer == (PeerID{})
	for {
		allowed := ctx.Err() == nil && e.Valid() && n.allowOutbound(e)
		n.mu.Lock()
		if err := ctx.Err(); err != nil {
			n.mu.Unlock()
			return nil, err
		}
		if err := n.state.runningError(); err != nil {
			n.mu.Unlock()
			return nil, err
		}
		if nodeOwned && !n.policy.Load().physicalEndpoint(e) {
			n.mu.Unlock()
			return nil, errors.New("invalid physical endpoint")
		}
		if !allowed {
			n.mu.Unlock()
			return nil, errOutboundEndpointDenied
		}
		if (!byEndpoint && !n.peerPathModeLocked(peer).allowsDirect()) || !n.endpointAllowedLocked(e.Network, e.Address, false) {
			n.mu.Unlock()
			return nil, ErrPathPolicy
		}
		if s, _ := n.directEndpointLocked(peer, e, byEndpoint); s != nil {
			n.mu.Unlock()
			return s, nil
		}
		a := n.directDials[key]
		if a == nil {
			a = &endpointAttempt{done: make(chan struct{})}
			n.directDials[key] = a
			if !nodeOwned {
				// A peer dial races transports and cancels the losing candidate.
				n.mu.Unlock()
				n.runEndpointDial(ctx, key, a)
				return a.session, a.err
			}
			n.wg.Go(func() { n.runEndpointDial(n.ctx, key, a) })
		}
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.ctx.Done():
			return nil, ErrNodeClosed
		case <-a.done:
			if n.ctx.Err() != nil {
				return nil, ErrNodeClosed
			}
			if byEndpoint || !errors.Is(a.err, context.Canceled) || ctx.Err() != nil {
				return a.session, a.err
			}
			// The originating peer dial won on its other transport. Try again.
		}
	}
}

func (n *Node) runEndpointDial(ctx context.Context, key endpointDialKey, a *endpointAttempt) {
	e, peer := key.endpoint, key.peer
	a.session, a.err = n.dialTransport(ctx, peer, e)
	if a.err != nil {
		if err := ctx.Err(); err != nil {
			a.err = err
		} else {
			n.dialFailures.Add(1)
		}
	}
	n.mu.Lock()
	if peer == (PeerID{}) && a.err != nil && n.ctx.Err() == nil {
		n.lastConnectError = fmt.Sprintf("connect %s %s: %v", e.Network, e.Address, a.err)
	}
	delete(n.directDials, key)
	close(a.done)
	n.mu.Unlock()
}

func (n *Node) dialTransport(ctx context.Context, peer PeerID, e Endpoint) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, n.o.DialTimeout)
	defer cancel()
	disclose := peer == (PeerID{}) && slices.Contains(n.o.Auth.TrustedEndpoints, e)
	if e.Network == "udp" {
		transport := n.transports[e.Address.Addr().Is6()]
		if transport == nil {
			return nil, fmt.Errorf("%w: no UDP socket for address family of %s", ErrPeerUnavailable, e.Address.Addr())
		}
		snapshot := n.cred.Load()
		q, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(e.Address), n.tlsConfig(peer, true, snapshot), transport.config)
		if err != nil {
			return nil, err
		}
		return n.attachQUIC(ctx, q, peer, true, snapshot, disclose)
	}
	network := "tcp4"
	if e.Address.Addr().Is6() {
		network = "tcp6"
	}
	c, err := n.o.Transport.DialTCP(ctx, network, e.Address.String())
	if err != nil {
		return nil, err
	}
	return n.attachTLS(ctx, c, peer, nil, true, nil, e.Address)
}
