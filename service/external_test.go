package service_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
)

// Exercise the same deployment across device loss and restart. The physical
// neighbor and its authenticated mesh port stay up throughout the test.
func TestExternalDeviceRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a, b := demo.NewHost(1), demo.NewHost(2)
	a.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	options, err := demo.NodeOptions(a, b)
	require.NoError(t, err)
	nodes, err := demo.Listen(ctx, "tcp", options[1:])
	require.NoError(t, err)
	remote := nodes[0]
	defer remote.Close()
	received := make(chan []byte, 1)
	port, err := remote.OpenIPPort(waysplice.IPPortOptions{Deliver: func(_ waysplice.PeerID, p []byte) {
		select {
		case received <- bytes.Clone(p):
		case <-ctx.Done():
		}
	}})
	require.NoError(t, err)
	require.NoError(t, remote.Start())

	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, options[0].Auth))
	path := filepath.Join(dir, "node.yml")
	ep := options[1].Transport.TCP4.Addr()
	config := fmt.Sprintf("revocation: {required: false}\ninterface: {mode: external, mtu: 1400}\nanycast_ips: [10.13.0.200]\nroutes: {accept: [{prefix: 0.0.0.0/0, via: fd13::3}]}\nstatic_peers: ['tcp://%s']\ntransport: {listen: {udp: ['127.0.0.1:0'], tcp: ['127.0.0.1:0']}}\n", ep)
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	require.NoError(t, service.Check(ctx, path, service.Options{}))
	_, err = service.Start(ctx, path, service.Options{})
	require.ErrorContains(t, err, "OpenInterface")

	var udp, tcp atomic.Int32
	var plan service.InterfaceConfig
	var device net.Conn
	host := service.Options{
		OpenInterface: func(_ context.Context, p service.InterfaceConfig) (io.ReadWriteCloser, error) {
			plan = p
			return device, nil
		},
		SocketControl: func(network, _ string, _ syscall.RawConn) error {
			switch network {
			case "tcp4":
				tcp.Add(1)
			case "udp4":
				udp.Add(1)
			}
			return nil
		},
	}
	var app net.Conn
	device, app = net.Pipe()
	defer app.Close()
	deadline, _ := ctx.Deadline()
	require.NoError(t, app.SetDeadline(deadline))
	svc, err := service.Start(ctx, path, host)
	require.NoError(t, err)
	defer func() { _ = svc.Close() }()
	require.Equal(t, netip.MustParsePrefix("10.13.0.1/24"), plan.IPv4)
	require.Equal(t, netip.MustParsePrefix("fd13::1/64"), plan.IPv6)
	require.Contains(t, plan.Routes, netip.MustParsePrefix("0.0.0.0/0"))
	snapshot, err := svc.Status(ctx, netip.MustParseAddr("172.30.0.1"))
	require.NoError(t, err)
	require.Equal(t, &waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Via: netip.MustParseAddr("fd13::3")}, snapshot.Destination.Route)
	require.Nil(t, snapshot.Destination.Gateway)
	require.Equal(t, a.AnycastIPs, plan.AnycastIPs)
	require.EqualValues(t, 1400, plan.MTU)
	require.Eventually(t, func() bool { paths, e := svc.Paths(ctx); return e == nil && len(paths) > 0 }, 5*time.Second, 10*time.Millisecond)
	require.Positive(t, udp.Load())
	require.GreaterOrEqual(t, tcp.Load(), int32(2))
	packet := make([]byte, 40)
	packet[0], packet[6], packet[7] = 0x60, 59, 64
	copy(packet[8:24], a.IPv6.AsSlice())
	copy(packet[24:40], b.IPv6.AsSlice())
	_, err = app.Write(packet)
	require.NoError(t, err)
	select {
	case got := <-received:
		require.Equal(t, packet, got)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	copy(packet[8:24], b.IPv6.AsSlice())
	copy(packet[24:40], a.IPv6.AsSlice())
	require.NoError(t, port.WriteIP(a.ID, packet))
	reply := make([]byte, len(packet))
	_, err = io.ReadFull(app, reply)
	require.NoError(t, err)
	require.Equal(t, packet, reply)
	require.NoError(t, app.Close())
	require.ErrorIs(t, svc.Wait(), io.EOF)
	_, err = svc.Status(ctx, netip.Addr{})
	require.ErrorIs(t, err, io.EOF)

	// Fail after acquisition and verify that startup closes the transferred
	// device before returning, even though the packet pump never started.
	if runtime.GOOS == "linux" {
		device, app = net.Pipe()
		defer app.Close()
		broken := host
		broken.SocketPath = filepath.Join(dir, "run", "waysplice.sock")
		require.NoError(t, os.Mkdir(filepath.Dir(broken.SocketPath), 0o700))
		require.NoError(t, os.WriteFile(broken.SocketPath, []byte("occupied"), 0o600))
		_, err = service.Start(ctx, path, broken)
		require.ErrorContains(t, err, "not a socket")
		_ = app.SetReadDeadline(deadline)
		_, err = app.Read(reply)
		require.ErrorIs(t, err, io.EOF)
	}
	device, app = net.Pipe()
	defer app.Close()
	restored, err := service.Start(ctx, path, host)
	require.NoError(t, err)
	require.NoError(t, restored.Close())
	require.NoError(t, restored.Wait())
	_, err = app.Read(reply)
	require.ErrorIs(t, err, io.EOF)
}
