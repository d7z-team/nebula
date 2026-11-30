package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"syscall"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
)

type endpoints struct{ UDP, TCP []netip.AddrPort }

func (e *endpoints) equal(other *endpoints) bool {
	if e == nil || other == nil {
		return e == other
	}
	return slices.Equal(e.UDP, other.UDP) && slices.Equal(e.TCP, other.TCP)
}

func (e endpoints) list() []waysplice.Endpoint {
	var all []waysplice.Endpoint
	for _, ap := range e.UDP {
		all = append(all, waysplice.Endpoint{Network: "udp", Address: ap})
	}
	for _, ap := range e.TCP {
		all = append(all, waysplice.Endpoint{Network: "tcp", Address: ap})
	}
	return all
}

func (c *config) prepareTransport() error {
	t := &c.opts.Transport
	t.AdvertiseEndpoints = c.Transport.Advertise.list()
	t.HideEndpoints = c.Transport.HideEndpoints
	t.ALPN = c.Transport.ALPN
	c.opts.DialTimeout = c.DialTimeout
	c.opts.Probe.Interval = c.Probe.Interval
	c.opts.Probe.FailureThreshold = c.Probe.FailureThreshold
	groups := []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	for _, name := range c.Transport.CurvePreferences {
		i := slices.IndexFunc(groups, func(g tls.CurveID) bool { return g.String() == name })
		if i < 0 {
			return fmt.Errorf("transport.curve_preferences: unknown TLS group %q", name)
		}
		t.CurvePreferences = append(t.CurvePreferences, groups[i])
	}
	if c.Transport.SocketMark != 0 && runtime.GOOS != "linux" {
		return errors.New("transport.socket_mark requires Linux")
	}
	if c.Transport.Listen != nil {
		seen := map[string]bool{}
		for _, ep := range c.Transport.Listen.list() {
			family := socketNetwork(ep.Network, ep.Address.Addr())
			if !ep.Address.IsValid() || ep.Address.Addr().Is4In6() || ep.Address.Addr().IsMulticast() || seen[family] {
				return fmt.Errorf("transport.listen: invalid or duplicate %s listener", family)
			}
			seen[family] = true
		}
	}
	peers, err := deploycfg.StaticEndpoints(c.StaticPeers, c.cluster)
	if err != nil {
		return err
	}
	for _, ep := range peers {
		if ep.Network == "udp" && c.Transport.Listen != nil && !slices.ContainsFunc(c.Transport.Listen.UDP, func(a netip.AddrPort) bool { return a.Addr().Is4() == ep.Address.Addr().Is4() }) {
			return fmt.Errorf("static_peers: missing UDP listener for udp://%s", ep.Address)
		}
	}
	c.opts.Auth.TrustedEndpoints = peers
	return nil
}

func socketNetwork(protocol string, ip netip.Addr) string {
	if ip.Is4() {
		return protocol + "4"
	}
	return protocol + "6"
}

func (c *config) hostDialer() *net.Dialer {
	d := &net.Dialer{Control: c.host.SocketControl}
	if c.Transport.SocketMark != 0 {
		d.Control = socketControl(c.Transport.SocketMark)
	}
	if d.Control != nil {
		d.Resolver = &net.Resolver{PreferGo: true, Dial: (&net.Dialer{Control: d.Control}).DialContext}
	}
	return d
}

// newNode owns the transport sockets until New succeeds.
func (c *config) newNode(ctx context.Context, check bool) (*waysplice.Node, error) {
	opts := c.opts
	if check {
		return waysplice.New(ctx, opts)
	}
	var owned []io.Closer
	defer func() {
		for _, resource := range owned {
			resource.Close()
		}
	}()
	dialer := c.hostDialer()
	lc := net.ListenConfig{Control: dialer.Control}
	if dialer.Control != nil {
		opts.Transport.DialTCP = dialer.DialContext
	}
	listen := c.Transport.Listen
	if listen == nil {
		listen = &endpoints{UDP: []netip.AddrPort{netip.AddrPortFrom(netip.IPv4Unspecified(), 4242), netip.AddrPortFrom(netip.IPv6Unspecified(), 4242)}}
	}
	for _, ep := range listen.list() {
		family := socketNetwork(ep.Network, ep.Address.Addr())
		if ep.Network == "udp" {
			pc, err := lc.ListenPacket(ctx, family, ep.Address.String())
			if err != nil {
				if c.Transport.Listen == nil && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
					continue
				}
				return nil, err
			}
			owned = append(owned, pc)
			c.logger.Printf("transport udp %s", pc.LocalAddr())
			if ep.Address.Addr().Is4() {
				opts.Transport.UDP4 = pc
			} else {
				opts.Transport.UDP6 = pc
			}
		} else {
			l, err := lc.Listen(ctx, family, ep.Address.String())
			if err != nil {
				return nil, err
			}
			owned = append(owned, l)
			c.logger.Printf("transport tcp %s", l.Addr())
			if ep.Address.Addr().Is4() {
				opts.Transport.TCP4 = l
			} else {
				opts.Transport.TCP6 = l
			}
		}
	}
	if c.Transport.Listen == nil && len(owned) == 0 {
		return nil, errors.New("no supported UDP address family")
	}
	node, err := waysplice.New(ctx, opts)
	if err == nil {
		owned = nil
	}
	return node, err
}

type contactNode interface {
	EndpointDialNeeded(waysplice.PeerID, waysplice.Endpoint) bool
	ConnectEndpoint(context.Context, waysplice.Endpoint) (waysplice.PeerID, error)
}

// maintainContact reconnects a configured physical contact after a partition.
func maintainContact(ctx context.Context, node contactNode, ep waysplice.Endpoint, logger *log.Logger) {
	var peer waysplice.PeerID
	delay := time.Second
	for ctx.Err() == nil {
		wait := time.Second
		if peer != (waysplice.PeerID{}) && !node.EndpointDialNeeded(peer, ep) {
			delay = time.Second
		} else {
			id, err := node.ConnectEndpoint(ctx, ep)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				logger.Printf("connect %s://%s: %v", ep.Network, ep.Address, err)
				delay = min(30*time.Second, delay*2)
				wait = delay*3/4 + rand.N(delay/4)
			} else {
				if peer != id || delay > time.Second {
					logger.Printf("connected %s at %s://%s", id, ep.Network, ep.Address)
				}
				peer = id
				delay = time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
