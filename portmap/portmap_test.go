package portmap

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUDPClientAssociations(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeUDP(ctx, listener, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp4", target.LocalAddr().String())
		}, UDPOptions{MaxSessions: 2, IdleTimeout: time.Second})
	}()
	defer func() {
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
	}()
	clients := make([]net.Conn, 3)
	for i := range clients {
		clients[i], err = net.Dial("udp4", listener.LocalAddr().String())
		require.NoError(t, err)
		defer clients[i].Close()
	}
	var packet [16]byte
	peers := make([]net.Addr, 2)
	for i := range peers {
		_, err = clients[i].Write([]byte{byte(i)})
		require.NoError(t, err)
		require.NoError(t, target.SetReadDeadline(time.Now().Add(2*time.Second)))
		var n int
		n, peers[i], err = target.ReadFrom(packet[:])
		require.NoError(t, err)
		require.Equal(t, []byte{byte(i)}, packet[:n])
	}
	require.NotEqual(t, peers[0].String(), peers[1].String())
	// Reply out of order and verify that each response reaches its own client.
	for _, i := range []int{1, 0} {
		_, err = target.WriteTo([]byte{byte(i)}, peers[i])
		require.NoError(t, err)
		require.NoError(t, clients[i].SetReadDeadline(time.Now().Add(2*time.Second)))
		n, err := clients[i].Read(packet[:])
		require.NoError(t, err)
		require.Equal(t, []byte{byte(i)}, packet[:n])
	}
	_, err = clients[2].Write([]byte("third"))
	require.NoError(t, err)
	require.NoError(t, target.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, _, err = target.ReadFrom(packet[:])
	var timeout net.Error
	require.True(t, errors.As(err, &timeout) && timeout.Timeout())
	require.Eventually(t, func() bool {
		_, err := clients[2].Write([]byte("retry"))
		if err != nil {
			return false
		}
		require.NoError(t, target.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
		n, _, err := target.ReadFrom(packet[:])
		return err == nil && string(packet[:n]) == "retry"
	}, 4*time.Second, 20*time.Millisecond)
}

func TestUDPCancelDuringTargetWrite(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	client, err := net.Dial("udp4", listener.LocalAddr().String())
	require.NoError(t, err)
	defer client.Close()

	target, reader := net.Pipe()
	defer reader.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- ServeUDP(ctx, listener, func(context.Context) (net.Conn, error) {
			return target, nil
		}, UDPOptions{})
	}()
	_, err = client.Write([]byte("request"))
	require.NoError(t, err)
	// Reading one byte leaves the forwarding goroutine blocked in Write.
	require.NoError(t, reader.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = reader.Read(make([]byte, 1))
	require.NoError(t, err)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("forwarder did not interrupt the target write")
	}
}

type interruptedListener struct {
	net.Listener
	calls    int
	retrying chan struct{}
}

func (l *interruptedListener) Accept() (net.Conn, error) {
	l.calls++
	switch l.calls {
	case 2:
		return l.Listener.Accept()
	case 3:
		close(l.retrying)
	}
	return nil, &net.DNSError{Err: "temporary listener error", IsTemporary: true}
}

func TestTCPAcceptRecoveryAndCancellation(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	l := &interruptedListener{Listener: listener, retrying: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	target, service := net.Pipe()
	defer service.Close()
	done := make(chan error, 1)
	go func() { done <- ServeTCP(ctx, l, func(context.Context) (net.Conn, error) { return target, nil }) }()
	client, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	require.NoError(t, err)
	defer client.Close()
	require.NoError(t, service.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = client.Write([]byte("after recovery"))
	require.NoError(t, err)
	buf := make([]byte, len("after recovery"))
	_, err = io.ReadFull(service, buf)
	require.NoError(t, err)
	require.Equal(t, "after recovery", string(buf))
	select {
	case <-l.retrying:
	case <-ctx.Done():
		t.Fatal("listener did not enter backoff")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("shutdown blocked in Accept")
	}
}
