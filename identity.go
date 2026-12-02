package waysplice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
)

// LocalCertificates contains a leaf-first TLS identity chain and its cluster grant.
// Grant is leaf-first, followed by site issuers and the cluster CA.
type LocalCertificates struct {
	Node  tls.Certificate
	Grant [][]byte
}

type credentials struct {
	LocalCertificates
	cmsSigner             tls.Certificate // Grant leaf and membership evidence for CMS.
	nodeChain, grantChain []*x509.Certificate
	identity              pki.Identity
	until                 time.Time
}

// CertificatePurpose distinguishes authentication from network authorization.
type CertificatePurpose uint8

const (
	NodeIdentity CertificatePurpose = iota + 1
	ClusterGrant
)

// ChainCheck describes one verified candidate path. Certificates are read-only.
type ChainCheck struct {
	Purpose CertificatePurpose
	Member  PeerID
	Local   bool
	Usage   x509.ExtKeyUsage
	Chain   []*x509.Certificate
}

func prepareCertificates(c LocalCertificates) (*credentials, error) {
	if len(c.Node.Certificate) == 0 {
		return nil, errors.New("node identity chain required")
	}
	c.Node.Certificate = cloneBytesList(c.Node.Certificate)
	nodes, err := pki.ParseChain(c.Node.Certificate)
	if err != nil {
		return nil, err
	}
	leaf := nodes[0]
	c.Node = tls.Certificate{Certificate: c.Node.Certificate, PrivateKey: c.Node.PrivateKey, Leaf: leaf, SupportedSignatureAlgorithms: slices.Clone(c.Node.SupportedSignatureAlgorithms)}
	c.Grant = cloneBytesList(c.Grant)
	chain, err := pki.ParseChain(c.Grant)
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(chain); i++ {
		if err := chain[i-1].CheckSignatureFrom(chain[i]); err != nil {
			return nil, err
		}
	}
	if !pki.MatchesKey(c.Node.PrivateKey, leaf) || !pki.MatchesKey(c.Node.PrivateKey, chain[0]) {
		return nil, errors.New("grant, node and private key must match")
	}
	id, err := pki.ReadIdentity(chain[0])
	if err != nil {
		return nil, err
	}
	signer := tls.Certificate{PrivateKey: c.Node.PrivateKey, Leaf: chain[0], Certificate: slices.Concat(c.Grant, c.Node.Certificate)}
	size := len(chain[0].RawIssuer)
	for _, der := range signer.Certificate {
		size += len(der)
	}
	if size > maxCredentialBytes {
		return nil, errors.New("credential set exceeds frame budget")
	}
	return &credentials{LocalCertificates: c, cmsSigner: signer, nodeChain: nodes, grantChain: chain, identity: id}, nil
}

func cloneBytesList(list [][]byte) [][]byte {
	out := slices.Clone(list)
	for i, b := range out {
		out[i] = bytes.Clone(b)
	}
	return out
}

func (n *Node) authorizeGrant(ctx context.Context, p *topologyView, peer PeerID, chain []*x509.Certificate) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if _, local := p.members[n.id]; !local || peer == (PeerID{}) {
		return time.Time{}, ErrPathPolicy
	}
	paths, err := pki.VerifyGrant(chain, n.roots, p.cluster, peer, time.Now())
	if err != nil {
		return time.Time{}, err
	}
	return n.chainDeadline(ctx, ChainCheck{Purpose: ClusterGrant, Member: peer, Local: peer == n.id, Usage: x509.ExtKeyUsageCodeSigning}, paths)
}

func earlierDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// A hook can shorten a PKIX path's lifetime or deny that particular path.
func (n *Node) chainDeadline(ctx context.Context, check ChainCheck, paths [][]*x509.Certificate) (time.Time, error) {
	var best time.Time
	var denied error
	for _, path := range paths {
		end := path[0].NotAfter
		for _, c := range path[1:] {
			end = earlierDeadline(c.NotAfter, end)
		}
		if n.crls == nil {
			if !n.o.Auth.AllowUnknownRevocation && slices.ContainsFunc(path[:len(path)-1], func(cert *x509.Certificate) bool { return !pkihttp.HasRecoveryPoint(cert) }) {
				denied = errors.New("missing HTTPS CRL distribution point")
				continue
			}
		} else {
			limit, err := n.crls.Check(ctx, path, n.o.Auth.AllowUnknownRevocation)
			if err != nil {
				denied = err
				continue
			}
			if !limit.IsZero() {
				end = earlierDeadline(end, limit)
			}
		}
		if n.o.Auth.CheckChain != nil {
			check.Chain = path
			limit, err := n.o.Auth.CheckChain(ctx, check)
			if err != nil {
				denied = err
				continue
			}
			if !limit.IsZero() {
				end = earlierDeadline(limit, end)
			}
		}
		if end.After(best) {
			best = end
		}
	}
	if !time.Now().Before(best) {
		return time.Time{}, errors.Join(ErrPathPolicy, denied, ctx.Err())
	}
	return best, ctx.Err()
}

// DialCertificateTCP uses an existing authorized path for a certificate HTTP service.
// Requiring a usable path avoids waiting for bootstrap authentication during CRL fetching.
func (n *Node) DialCertificateTCP(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n.mu.Lock()
	p := n.policy.Load()
	connected := false
	if n.state == running && address.IsValid() && address.Port() != 0 &&
		p.cluster.Contains(address.Addr()) && n.ready(p) && n.o.Auth.DialMeshTCP != nil {
		identity := n.cred.Load().identity
		source := identity.IPv4
		if address.Addr().Is6() {
			source = identity.IPv6
		}
		packet := innerPacket{source: source, destination: address.Addr()}
		for _, paths := range n.peers {
			if n.preferredSessionLocked(paths, false, &packet) != nil {
				connected = true
				break
			}
		}
	}
	n.mu.Unlock()
	if !connected {
		return nil, pkihttp.ErrMeshUnavailable
	}
	return n.o.Auth.DialMeshTCP(ctx, address)
}

func (n *Node) credentialDeadline(ctx context.Context, p *topologyView, c *credentials) (time.Time, error) {
	if sha256.Sum256(c.grantChain[len(c.grantChain)-1].Raw) != n.clusterFingerprint || c.identity.ID != n.id || !p.acceptsIdentity(c.identity) {
		return time.Time{}, ErrPathPolicy
	}
	grant, err := n.authorizeGrant(ctx, p, n.id, c.grantChain)
	if err != nil {
		return time.Time{}, err
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		_, end, err := n.authorizeNode(ctx, c.nodeChain, usage, true)
		if err != nil {
			return time.Time{}, err
		}
		grant = earlierDeadline(end, grant)
	}
	return grant, nil
}

func (n *Node) authorizeNode(ctx context.Context, chain []*x509.Certificate, usage x509.ExtKeyUsage, local bool) (PeerID, time.Time, error) {
	id, paths, err := pki.VerifyNode(chain, n.o.Auth.RootCA, usage, time.Now())
	if err != nil {
		return PeerID{}, time.Time{}, err
	}
	end, err := n.chainDeadline(ctx, ChainCheck{Purpose: NodeIdentity, Member: id, Usage: usage, Local: local}, paths)
	return id, end, err
}

// memberDeadline verifies the node certificate and grant used by one side of a session.
func (n *Node) memberDeadline(ctx context.Context, p *topologyView, peer PeerID, node, grant []*x509.Certificate, usage x509.ExtKeyUsage) (time.Time, error) {
	id, nodeEnd, err := n.authorizeNode(ctx, node, usage, peer == n.id)
	if err != nil || id != peer {
		return time.Time{}, errors.Join(ErrPathPolicy, err)
	}
	grantEnd, err := n.authorizeGrant(ctx, p, peer, grant)
	if err != nil {
		return time.Time{}, err
	}
	return earlierDeadline(nodeEnd, grantEnd), nil
}

// authorizationDeadline uses the credentials actually presented by both sides.
func (s *session) authorizationDeadline(ctx context.Context, p *topologyView) (time.Time, error) {
	if !p.acceptsIdentity(s.localIdentity) {
		return time.Time{}, ErrPathPolicy
	}
	local, remote := handshakeUsages(s.outgoing)
	localEnd, err := s.n.memberDeadline(ctx, p, s.n.id, s.localNode, s.localGrant, local)
	if err != nil {
		return time.Time{}, err
	}
	remoteEnd, err := s.n.memberDeadline(ctx, p, s.peer, s.state.PeerCertificates, s.remoteGrant, remote)
	if err != nil {
		return time.Time{}, err
	}
	return earlierDeadline(localEnd, remoteEnd), nil
}

// ReloadCertificates verifies and atomically installs a complete credential set
// for the same member. An error leaves the current set in place. New handshakes
// and signatures use the new credentials. Paths reports the certificates
// actually used by established sessions.
func (n *Node) ReloadCertificates(ctx context.Context, in LocalCertificates) error {
	c, err := prepareCertificates(in)
	if err != nil {
		return err
	}
	ctx, finish, err := n.beginPolicyUpdate(ctx)
	if err != nil {
		return err
	}
	defer finish()
	p := n.policy.Load()
	end, err := n.credentialDeadline(ctx, p, c)
	if err != nil {
		return err
	}
	if err := n.checkLocalIntroductionBudget(p, c); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == closed || n.ctx.Err() != nil {
		return ErrNodeClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(end) {
		return ErrPathPolicy
	}
	c.until = end
	n.cred.Store(c)
	return nil
}

func (n *Node) memberOf(p *topologyView) bool {
	if p == nil || p != n.policy.Load() {
		return false
	}
	_, ok := p.members[n.id]
	return ok
}

func (n *Node) ready(p *topologyView) bool {
	return n.memberOf(p) && time.Now().Before(n.cred.Load().until)
}

// CRLStatus describes the last online check for an issuer.
type CRLStatus = pkihttp.CRLStatus

// RevocationStatus reports the issuers encountered while verifying credentials.
func (n *Node) RevocationStatus() []CRLStatus { return n.crls.Status() }

func (n *Node) monitorRevocation() {
	delay := pkihttp.ReviewInterval
	if n.cred.Load().until.IsZero() {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-timer.C:
		case <-n.crls.Changed:
		}
		if n.cred.Load().until.IsZero() || len(n.crls.Status()) > 0 {
			_ = n.updatePolicy(n.ctx, nil)
		}
		delay = pkihttp.ReviewInterval - 10*time.Second
		if !n.ready(n.policy.Load()) {
			delay = 5 * time.Second
		}
		for _, s := range n.crls.Status() {
			if remaining := time.Until(s.NextUpdate); remaining > 0 {
				delay = min(delay, max(time.Second, remaining-time.Second))
			}
		}
		timer.Reset(max(time.Second, delay))
	}
}
