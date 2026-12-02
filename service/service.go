// Package service runs a mesh node from a deployment file.
package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/service/internal/localsocket"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
	"gopkg.d7z.net/waysplice/waysplicetun"
)

// Options connects a deployment to its host. The zero value uses the system network.
type Options struct {
	// DialMeshTCP connects through the host VPN only, without physical fallback.
	// Native TUN and netstack modes provide their own mesh dialer.
	DialMeshTCP func(context.Context, netip.AddrPort) (net.Conn, error)
	SocketPath  string
	Diagnostics io.Writer
	// OpenInterface creates the device for external mode. Each Read or Write transfers
	// one IP datagram without a link header. Close must unblock concurrent reads and
	// writes. Ownership transfers to the service when this callback succeeds.
	OpenInterface func(context.Context, InterfaceConfig) (io.ReadWriteCloser, error)
	// SocketControl runs before binding physical listeners or dialing physical TCP,
	// host CRL and renewal services, and their DNS servers. It is mutually exclusive with socket_mark.
	SocketControl func(network, address string, conn syscall.RawConn) error
}

// InterfaceConfig describes the verified addresses, enabled VIPs and effective
// routes to install on an external packet interface. IPv4 and IPv6 retain host bits.
type InterfaceConfig struct {
	IPv4, IPv6 netip.Prefix
	AnycastIPs []netip.Addr
	Routes     []netip.Prefix
	MTU        uint32
}

// Service owns one running node and its deployment resources.
type Service struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	node     *waysplice.Node
	forwards []localapi.ForwardStatus
	requests chan managementRequest
	done     chan struct{}
	err      error
}

var errClosed = errors.New("service closed")

// Check validates the deployment offline without binding sockets or opening a device.
func Check(ctx context.Context, path string, opts Options) error {
	c, err := loadConfig(path, opts)
	if err != nil {
		return err
	}
	node, _, err := c.prepare(ctx, true)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer node.Close()
	if c.Interface.Mode == "tun" {
		err = (waysplicetun.Options{Name: c.Interface.Name, MTU: c.Interface.MTU, RouteTable: c.Interface.RouteTable}).Validate(node)
	} else {
		_, err = node.LinkMTU(c.Interface.MTU)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	c.logger.Printf("configuration valid for %s", node.ID())
	return context.Cause(ctx)
}

// Start returns when the local node and its interfaces are ready. Configured
// neighbors may still be offline. Canceling ctx stops the service.
func Start(ctx context.Context, path string, opts Options) (*Service, error) {
	c, err := loadConfig(path, opts)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	s := &Service{ctx: ctx, cancel: cancel, requests: make(chan managementRequest), done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		s.err = s.run(c, ready)
		if s.err != nil {
			s.err = fmt.Errorf("%s: %w", path, s.err)
		}
		cancel(s.err)
		close(s.done)
	}()
	select {
	case <-ready:
		return s, nil
	case <-s.done:
		return nil, s.err
	}
}

// Wait blocks until all owned resources have been released. It reports parent
// cancellation or the first background failure. Explicit Close returns nil.
func (s *Service) Wait() error {
	<-s.done
	if errors.Is(s.err, errClosed) {
		return nil
	}
	return s.err
}

// Close stops the service and waits for shutdown. It is safe to call concurrently.
func (s *Service) Close() error {
	s.cancel(errClosed)
	return s.Wait()
}

func (c *config) prepare(ctx context.Context, check bool) (*waysplice.Node, *trustPolicy, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, nil, err
	}
	opts := c.host
	if c.Transport.SocketMark != 0 && opts.SocketControl != nil {
		return nil, nil, errors.New("configure either SocketControl or transport.socket_mark")
	}
	if !check && c.Interface.Mode == "external" {
		if opts.OpenInterface == nil {
			return nil, nil, errors.New("external mode requires OpenInterface")
		}
	}
	management := c.Management || opts.SocketPath != ""
	if management && runtime.GOOS != "linux" {
		return nil, nil, errors.New("local management requires Linux")
	}
	if opts.SocketPath != "" && !filepath.IsAbs(opts.SocketPath) {
		return nil, nil, errors.New("management socket requires an absolute path")
	}
	revoked := new(trustPolicy)
	if _, err := revoked.load(c.settings); err != nil {
		return nil, nil, err
	}
	c.opts.Auth.CheckChain = revoked.check
	c.meshDial = opts.DialMeshTCP
	c.opts.Auth.DialMeshTCP = func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
		if c.meshDial == nil {
			return nil, pkihttp.ErrMeshUnavailable
		}
		return c.meshDial(ctx, address)
	}
	node, err := c.newNode(ctx, check)
	if err != nil {
		return nil, nil, err
	}
	return node, revoked, nil
}

func (s *Service) run(c *config, ready chan struct{}) error {
	ctx := s.ctx
	opts := c.host
	node, revoked, err := c.prepare(ctx, false)
	if err != nil {
		return err
	}
	defer node.Close()
	logger := c.logger

	s.node = node
	var tasks []func() error
	var network *waysplicegvisor.Network
	switch c.Interface.Mode {
	case "tun":
		device, err := waysplicetun.Open(node, waysplicetun.Options{Name: c.Interface.Name, MTU: c.Interface.MTU, RouteTable: c.Interface.RouteTable})
		if err != nil {
			return err
		}
		defer device.Close()
		c.meshDial = device.DialTCP
		tasks = append(tasks, func() error { return device.Run(ctx) })
	case "external":
		mtu, err := node.LinkMTU(c.Interface.MTU)
		if err != nil {
			return err
		}
		addresses, cluster := node.Addresses(), node.Cluster()
		plan := InterfaceConfig{
			IPv4:       netip.PrefixFrom(addresses.IPv4, cluster.Subnet(addresses.IPv4).Bits()),
			IPv6:       netip.PrefixFrom(addresses.IPv6, cluster.Subnet(addresses.IPv6).Bits()),
			AnycastIPs: node.LocalAnycastIPs(),
			Routes:     node.InterfacePrefixes(waysplice.RouteTable{}),
			MTU:        mtu,
		}
		file, err := opts.OpenInterface(ctx, plan)
		if err != nil {
			return err
		}
		if file == nil {
			return errors.New("OpenInterface returned a nil device")
		}
		device, err := ipdevice.Attach(node, file, waysplice.IPPortOptions{}, s.cancel)
		if err != nil {
			file.Close()
			return err
		}
		defer device.Close()
		tasks = append(tasks, func() error { return device.Run(ctx) })
	case "netstack":
		network, err = waysplicegvisor.NewNetwork(node, waysplicegvisor.Options{MTU: c.Interface.MTU}, waysplice.RouteTable{})
		if err != nil {
			return err
		}
		defer network.Close()
		c.meshDial = network.DialTCP
	}
	var bound []io.Closer
	defer func() {
		for _, resource := range bound {
			resource.Close()
		}
	}()
	for _, b := range c.bindings {
		forward, err := openForward(ctx, b, network)
		if err != nil {
			return fmt.Errorf("bind %s %s: %w", b.Protocol, b.Listen, err)
		}
		tasks = append(tasks, forward.run)
		bound = append(bound, forward.listener)
		s.forwards = append(s.forwards, forward.status)
		logger.Printf("forward %s %s -> %s", b.Protocol, forward.status.Listen, b.Target)
	}
	if c.Management || opts.SocketPath != "" {
		path := opts.SocketPath
		if path == "" {
			path = localapi.DefaultSocket()
		}
		l, err := localsocket.Listen(path)
		if err != nil {
			return fmt.Errorf("management %s: %w", path, err)
		}
		defer l.Close()
		logger.Printf("management socket %s", path)
		tasks = append(tasks, func() error { return s.serveHTTP(l) })
	}
	if err := node.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for _, ep := range c.opts.Auth.TrustedEndpoints {
		wg.Go(func() { maintainContact(ctx, node, ep, logger) })
	}
	for _, task := range tasks {
		wg.Go(func() {
			if err := task(); err != nil {
				s.cancel(err)
			}
		})
	}
	bound = nil // Each running forward now owns its listener.
	defer func() {
		s.cancel(nil)
		wg.Wait()
	}()
	logger.Printf("ready peer=%s ipv4=%s ipv6=%s mode=%s", node.ID(), node.Addresses().IPv4, node.Addresses().IPv6, c.Interface.Mode)
	if err := context.Cause(ctx); err != nil {
		return err
	}
	close(ready)
	return c.monitor(ctx, node, revoked, s.requests)
}
