// Package waysplicetun attaches a mesh node to a nonpersistent Linux layer 3 device.
package waysplicetun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"
)

// Options describes a host interface and its downstream gateways.
type Options struct {
	Name string
	MTU  uint32
	// RouteTable is a Linux routing table number. Zero uses the main table.
	RouteTable      uint32
	Routes          waysplice.RouteTable
	ObserveTransmit func(waysplice.TransmitResult)
}

// Validate checks device settings without opening a TUN device.
func (o Options) Validate(n *waysplice.Node) error {
	_, err := o.validate(n)
	return err
}

func (o Options) validate(n *waysplice.Node) (uint32, error) {
	mtu, err := n.LinkMTU(o.MTU)
	if err != nil {
		return 0, err
	}
	return mtu, o.ValidateRoutes(n.InterfacePrefixes(o.Routes))
}

// ValidateRoutes checks interface naming and Linux routing table constraints offline.
func (o Options) ValidateRoutes(prefixes []netip.Prefix) error {
	if len(o.Name) > 15 || strings.ContainsAny(o.Name, "/:% \t\n\x00") || o.Name == "." || o.Name == ".." {
		return fmt.Errorf("invalid TUN name %q", o.Name)
	}
	if o.RouteTable == 255 || o.RouteTable == 253 {
		return errors.New("reserved routing table")
	}
	for _, prefix := range prefixes {
		if prefix.Bits() == 0 && (o.RouteTable == 0 || o.RouteTable == 254) {
			return errors.New("a default route requires an independent routing table")
		}
	}
	return nil
}

// Device owns its nonpersistent interface, routes and node IP port.
type Device struct {
	device *ipdevice.Device
	dialer *net.Dialer
}

// DialTCP connects through this TUN device without physical fallback.
func (d *Device) DialTCP(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	return d.dialer.DialContext(ctx, "tcp", address.String())
}

// Run transfers datagrams until cancellation, Close or a device error.
func (d *Device) Run(ctx context.Context) error { return d.device.Run(ctx) }

// Close releases the interface and wakes pending I/O.
func (d *Device) Close() { d.device.Close() }
