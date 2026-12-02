package waysplicetun

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Open creates and configures a Linux TUN device. Start the node before calling Run.
func Open(n *waysplice.Node, o Options) (*Device, error) {
	mtu, err := o.validate(n)
	if err != nil {
		return nil, err
	}
	req, err := unix.NewIfreq(cmp.Or(o.Name, "waysplice0"))
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("create %s: %w", req.Name(), err)
	}
	f := os.NewFile(uintptr(fd), req.Name())
	var installed bool
	defer func() {
		if !installed {
			_ = f.Close()
		}
	}()
	link, err := netlink.LinkByName(req.Name())
	if err != nil {
		return nil, err
	}
	if err = netlink.LinkSetMTU(link, int(mtu)); err != nil {
		return nil, err
	}
	cluster := n.Cluster()
	addresses := n.Addresses()
	for _, addr := range append([]netip.Addr{addresses.IPv4, addresses.IPv6}, n.LocalAnycastIPs()...) {
		ip := net.IP(addr.AsSlice())
		flags := unix.IFA_F_NOPREFIXROUTE
		if addr.Is6() {
			flags |= unix.IFA_F_NODAD
		}
		bits := addr.BitLen()
		if addr == addresses.IPv4 || addr == addresses.IPv6 {
			bits = cluster.Subnet(addr).Bits()
		}
		a := netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, addr.BitLen())}, Flags: flags}
		if err = netlink.AddrAdd(link, &a); err != nil {
			return nil, fmt.Errorf("assign %s: %w", addr, err)
		}
	}
	if err = netlink.LinkSetUp(link); err != nil {
		return nil, err
	}
	for _, p := range n.InterfacePrefixes(o.Routes) {
		dst := net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
		src := addresses.IPv4
		if p.Addr().Is6() {
			src = addresses.IPv6
		}
		r := netlink.Route{LinkIndex: link.Attrs().Index, Table: int(o.RouteTable), Dst: &dst, Src: src.AsSlice(), Scope: netlink.SCOPE_LINK}
		if err = netlink.RouteAdd(&r); err != nil {
			return nil, fmt.Errorf("install %s on %s: %w", p, req.Name(), err)
		}
	}
	var resolve func(netip.Addr, []byte) (waysplice.PeerID, error)
	if o.Routes.Len() > 0 {
		resolve = o.Routes.ResolveNextHop
	}
	device, err := ipdevice.Attach(n, f, waysplice.IPPortOptions{ResolveNextHop: resolve, ObserveTransmit: o.ObserveTransmit}, nil)
	if err != nil {
		return nil, err
	}
	installed = true
	dialer := &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), req.Name()) })
		if err != nil {
			return err
		}
		return bindErr
	}}
	return &Device{device: device, dialer: dialer}, nil
}
