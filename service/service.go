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

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/internal/ipdevice"
	"gopkg.d7z.net/nebula/nebulagvisor"
	"gopkg.d7z.net/nebula/nebulatun"
	"gopkg.d7z.net/nebula/service/internal/localsocket"
	"gopkg.d7z.net/nebula/service/localapi"
)

// Options connects a deployment to its host. The zero value uses the system network.
type Options struct {
	// StateDir supplies the default CRL cache parent. Relative paths use the
	// deployment directory. An explicit revocation.cache_dir takes precedence.
	StateDir    string
	SocketPath  string
	Diagnostics io.Writer
	// OpenInterface creates the device for external mode. Each Read or Write transfers
	// one IP datagram without a link header. Close must unblock concurrent reads and
	// writes. Ownership transfers to the service when this callback succeeds.
	OpenInterface func(context.Context, InterfaceConfig) (io.ReadWriteCloser, error)
	// SocketControl runs before binding physical listeners or dialing physical TCP,
	// host CRL and renewal services, and their DNS servers. It is mutually exclusive with socket_mark.
	SocketControl func(network, address string, conn syscall.RawConn) error
	// DialMesh dials additional mesh-side CRL sources in external mode.
	DialMesh func(context.Context, string, string) (net.Conn, error)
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
	node     *nebula.Node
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
		err = (nebulatun.Options{Name: c.Interface.Name, MTU: c.Interface.MTU, RouteTable: c.Interface.RouteTable}).Validate(node)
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

func (c *config) prepare(ctx context.Context, check bool) (*nebula.Node, *revocations, error) {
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
		for _, source := range c.Revocation.CRLs {
			if source.Via == "mesh" && opts.DialMesh == nil {
				return nil, nil, errors.New("external mesh CRL subscription requires DialMesh")
			}
		}
	}
	management := c.Management || opts.SocketPath != ""
	if management && runtime.GOOS != "linux" {
		return nil, nil, errors.New("local management requires Linux")
	}
	if opts.SocketPath != "" && !filepath.IsAbs(opts.SocketPath) {
		return nil, nil, errors.New("management socket requires an absolute path")
	}
	revoked, err := c.openRevocations(ctx, check)
	if err != nil {
		return nil, nil, err
	}
	c.opts.Auth.CheckChain = revoked.check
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
	var network *nebulagvisor.Network
	switch c.Interface.Mode {
	case "tun":
		device, err := nebulatun.Open(node, nebulatun.Options{Name: c.Interface.Name, MTU: c.Interface.MTU, RouteTable: c.Interface.RouteTable})
		if err != nil {
			return err
		}
		defer device.Close()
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
			Routes:     node.InterfacePrefixes(nebula.RouteTable{}),
			MTU:        mtu,
		}
		file, err := opts.OpenInterface(ctx, plan)
		if err != nil {
			return err
		}
		if file == nil {
			return errors.New("OpenInterface returned a nil device")
		}
		device, err := ipdevice.Attach(node, file, nebula.IPPortOptions{}, s.cancel)
		if err != nil {
			file.Close()
			return err
		}
		defer device.Close()
		tasks = append(tasks, func() error { return device.Run(ctx) })
	case "netstack":
		network, err = nebulagvisor.NewNetwork(node, nebulagvisor.Options{MTU: c.Interface.MTU}, nebula.RouteTable{})
		if err != nil {
			return err
		}
		defer network.Close()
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
	return c.monitor(ctx, node, network, revoked, s.requests)
}
