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
type Dial func(ctx context.Context) (net.Conn, error)

// ServeTCP owns listener, forwards accepted streams, and waits for its connections
// to close on cancellation. TCP half-close preserves replies after a request EOF.
func ServeTCP(ctx context.Context, listener net.Listener, dial Dial) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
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
		wg.Go(func() {
			defer client.Close()
			target, err := dial(ctx)
			if err != nil {
				return
			}
			defer target.Close()
			abort := context.AfterFunc(ctx, func() {
				client.Close()
				target.Close()
			})
			defer abort()
			copyTo := func(dst, src net.Conn) {
				if _, err := io.Copy(dst, src); err == nil {
					if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
						return
					}
				}
				dst.Close()
				src.Close()
			}
			var back sync.WaitGroup
			back.Go(func() { copyTo(client, target) })
			copyTo(target, client)
			back.Wait()
		})
	}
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
			c, err = dial(ctx)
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
