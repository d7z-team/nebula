// Package portmap forwards host or user-space sockets to fixed TCP and UDP targets.
package portmap

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/netlisten"
)

// Dial opens a new connection to a fixed target. It must honor ctx while dialing.
// ServeTCP and ServeUDP allow up to 15 seconds per attempt.
type Dial func(ctx context.Context) (net.Conn, error)

func (dial Dial) connect(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return dial(ctx)
}

// TCPOptions bounds the connections owned by one TCP listener.
type TCPOptions struct {
	// MaxConnections includes pending target dials. Zero selects 128.
	MaxConnections int
	// IdleTimeout is refreshed by forwarded bytes in either direction. Zero selects five minutes.
	IdleTimeout time.Duration
}

// ServeTCP owns listener, rejects excess connections and waits for admitted
// connections on shutdown. Target dials have a 15-second deadline.
func ServeTCP(ctx context.Context, listener net.Listener, dial Dial, opts TCPOptions) error {
	if opts.MaxConnections < 0 || opts.IdleTimeout < 0 {
		listener.Close()
		return errors.New("negative TCP connection limit or timeout")
	}
	if opts.MaxConnections == 0 {
		opts.MaxConnections = 128
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = 5 * time.Minute
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	slots := make(chan struct{}, opts.MaxConnections)
	var wg sync.WaitGroup
	defer func() {
		stop()
		cancel()
		listener.Close()
		wg.Wait()
	}()
	for {
		client, err := netlisten.AcceptTCP(listener, ctx.Done())
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				target, err := dial.connect(ctx)
				if err != nil {
					client.Close()
					return
				}
				forwardTCP(ctx, client, target, opts.IdleTimeout)
			})
		default:
			client.Close()
		}
	}
}

type idleTimeoutWriter struct {
	dst   io.Writer
	timer *time.Timer
	idle  time.Duration
}

func (w idleTimeoutWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.timer.Reset(w.idle)
	}
	return n, err
}

func forwardTCP(ctx context.Context, client, target net.Conn, idle time.Duration) {
	closeBoth := sync.OnceFunc(func() {
		client.Close()
		target.Close()
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	timer := time.AfterFunc(idle, closeBoth)
	defer timer.Stop()
	copyTo := func(dst, src net.Conn) {
		if _, err := io.Copy(idleTimeoutWriter{dst, timer, idle}, src); err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		closeBoth()
	}
	repliesDone := make(chan struct{})
	go func() {
		defer close(repliesDone)
		copyTo(client, target)
	}()
	copyTo(target, client)
	<-repliesDone
}

// UDPOptions bounds live client associations on one listening socket.
type UDPOptions struct {
	// MaxSessions defaults to 1024.
	MaxSessions int
	// IdleTimeout defaults to two minutes and is refreshed by traffic in either direction.
	IdleTimeout time.Duration
}

// ServeUDP owns a UDP listener and preserves datagram boundaries and reply addresses.
// Each client gets one connected target socket. Cancellation releases all associations.
func ServeUDP(ctx context.Context, listener net.PacketConn, dial Dial, opts UDPOptions) error {
	if opts.MaxSessions < 0 || opts.IdleTimeout < 0 {
		listener.Close()
		return errors.New("negative UDP association limit or timeout")
	}
	if opts.MaxSessions == 0 {
		opts.MaxSessions = 1024
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = 2 * time.Minute
	}
	var mu sync.Mutex
	clients := make(map[netip.AddrPort]net.Conn)
	closeSockets := sync.OnceFunc(func() {
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range clients {
			c.Close()
		}
	})
	stop := context.AfterFunc(ctx, closeSockets)
	var wg sync.WaitGroup
	defer func() {
		stop()
		closeSockets()
		wg.Wait()
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := listener.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		udp, ok := from.(*net.UDPAddr)
		if !ok {
			return errors.New("listener must supply UDP addresses")
		}
		client := udp.AddrPort()
		mu.Lock()
		c := clients[client]
		full := len(clients) >= opts.MaxSessions
		mu.Unlock()
		if c == nil {
			if full {
				continue
			}
			c, err = dial.connect(ctx)
			if err != nil {
				continue
			}
			mu.Lock()
			if err := ctx.Err(); err != nil {
				mu.Unlock()
				c.Close()
				return err
			}
			clients[client] = c
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(clients, client)
					mu.Unlock()
					c.Close()
				}()
				var reply [65535]byte
				for {
					length, err := c.Read(reply[:])
					if err != nil {
						return
					}
					if err = c.SetDeadline(time.Now().Add(opts.IdleTimeout)); err != nil {
						return
					}
					if _, err = listener.WriteTo(reply[:length], udp); err != nil {
						return
					}
				}
			})
		}
		if err := c.SetDeadline(time.Now().Add(opts.IdleTimeout)); err != nil {
			c.Close()
			continue
		}
		if _, err := c.Write(buf[:n]); err != nil {
			c.Close()
		}
	}
}
