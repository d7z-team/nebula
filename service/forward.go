package service

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/portmap"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
)

type boundForward struct {
	status   localapi.ForwardStatus
	listener io.Closer
	run      func() error
}

func openForward(ctx context.Context, b deploycfg.Binding, n *waysplicegvisor.Network) (boundForward, error) {
	dialContext := n.DialContext
	direction := "host_to_mesh"
	if b.Mesh {
		dialContext = (&net.Dialer{}).DialContext
		direction = "mesh_to_host"
	}
	target := b.Target.String()
	dial := func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return dialContext(ctx, b.Protocol, target)
	}
	lc := net.ListenConfig{}
	family := socketNetwork(b.Protocol, b.Listen.Addr())
	var f boundForward
	var addr netip.AddrPort
	var err error
	if b.Protocol == "tcp" {
		var l net.Listener
		if b.Mesh {
			l, err = n.ListenTCP(b.Listen)
		} else {
			l, err = lc.Listen(ctx, family, b.Listen.String())
		}
		if err != nil {
			return f, err
		}
		f.listener = l
		f.run = func() error { return portmap.ServeTCP(ctx, l, dial) }
		addr = l.Addr().(*net.TCPAddr).AddrPort()
	} else {
		var pc net.PacketConn
		if b.Mesh {
			pc, err = n.ListenUDP(b.Listen)
		} else {
			pc, err = lc.ListenPacket(ctx, family, b.Listen.String())
		}
		if err != nil {
			return f, err
		}
		f.listener = pc
		f.run = func() error { return portmap.ServeUDP(ctx, pc, dial, portmap.UDPOptions{}) }
		addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	f.status = localapi.ForwardStatus{
		Direction: direction, Protocol: b.Protocol, Listen: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), Target: b.Target,
	}
	return f, nil
}
