package waysplice

import (
	"context"
	"maps"
	"slices"
	"time"
)

// ApplyTopology installs a private copy of the complete host-approved view.
// An invalid view leaves the current one in place. A valid view can withdraw
// the local member, in which case it succeeds and ControlStatus().Ready is false.
// Like Revalidate, it waits for pending grant writes after committing the view.
func (n *Node) ApplyTopology(ctx context.Context, t Topology) error {
	p, err := t.compile(n.Cluster(), n.id)
	if err != nil {
		return err
	}
	return n.updatePolicy(ctx, p)
}

// Revalidate reapplies the host's current chain decisions to local credentials,
// sessions and instance conflict claims. It clears cached introductions on commit.
// New admissions fail with ErrPolicyUpdating during review. Cancellation before
// commit leaves this review unapplied.
// After commit it waits for grant frames admitted under the previous policy to
// finish writing or reach their handshake deadline, even if ctx is canceled.
// ControlStatus, Paths and InspectIP report the outcome.
func (n *Node) Revalidate(ctx context.Context) error {
	n.crls.Recheck()
	return n.updatePolicy(ctx, nil)
}

func (n *Node) beginPolicyUpdate(parent context.Context) (context.Context, func(), error) {
	select {
	case <-parent.Done():
		return nil, nil, parent.Err()
	case <-n.ctx.Done():
		return nil, nil, ErrNodeClosed
	case n.policyWriter <- struct{}{}:
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(n.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
		<-n.policyWriter
	}, nil
}

func (n *Node) updatePolicy(ctx context.Context, next *topologyView) error {
	ctx, finish, err := n.beginPolicyUpdate(ctx)
	if err != nil {
		return err
	}
	defer finish()
	pendingGrants, err := n.reviewAndCommitPolicy(ctx, next)
	if err != nil {
		return err
	}
	n.enforcePathPolicy()
	for _, done := range pendingGrants {
		<-done
	}
	return nil
}

// The admission gate covers the snapshot through commit. Waiting for old
// grant writes happens after it opens so new-policy handshakes can proceed.
func (n *Node) reviewAndCommitPolicy(ctx context.Context, next *topologyView) ([]chan struct{}, error) {
	n.mu.Lock()
	n.reviewing.Store(true)
	defer n.reviewing.Store(false)
	old, creds := n.policy.Load(), n.cred.Load()
	conflicts := maps.Clone(n.conflicts)
	sessions := n.sessionListLocked()
	n.mu.Unlock()
	p := next
	if p == nil {
		// A new snapshot pointer invalidates authorizations in flight.
		view := *old
		p = &view
	}
	// A valid view may withdraw the local member. A zero deadline marks
	// current credentials unusable while the new topology takes effect.
	end, _ := n.credentialDeadline(ctx, p, creds)
	if after, local := p.members[n.id]; next != nil && local {
		before, existed := old.members[n.id]
		if !existed || next.automatic != old.automatic || next.multicast != old.multicast ||
			!slices.Equal(before.RoutedPrefixes, after.RoutedPrefixes) || !slices.Equal(before.Endpoints, after.Endpoints) ||
			!slices.Equal(before.AnycastIPs, after.AnycastIPs) || !slices.Equal(before.MulticastGroups, after.MulticastGroups) {
			if err := n.checkLocalIntroductionBudget(next, creds); err != nil {
				return nil, err
			}
		}
	}
	deadlines := make(map[*session]time.Time, len(sessions))
	for _, s := range sessions {
		d, err := s.authorizationDeadline(ctx, p)
		if err == nil && p.acceptsIdentity(s.remoteIdentity) {
			deadlines[s] = d
		}
	}
	n.verifyConflictClaims(ctx, p, conflicts)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil {
		return nil, ErrNodeClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n.applyConflictClaimsLocked(p, conflicts)
	for _, paths := range n.peers {
		for _, s := range paths.sessions {
			s.until = deadlines[s]
			if hold, ok := n.conflicts[s.peer]; ok && hold.selected && hold.keep == s.instance && time.Now().Before(s.until) && !s.closed.Load() {
				delete(n.conflicts, s.peer)
			}
		}
	}
	updated := *creds
	updated.until = end
	n.cred.Store(&updated)
	n.policy.Store(p)
	clear(n.routeCursors)
	clear(n.introduced)
	clear(n.discovered)
	clear(n.discoveredOwners)
	clear(n.observations)
	if next != nil {
		n.shaper.setRate(n.ctx, p.members[n.id].BytesPerSecond)
	}
	return slices.Collect(maps.Keys(n.grantWrites)), nil
}
