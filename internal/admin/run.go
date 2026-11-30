// Package admin runs the local signing panel and its optional node-facing listener.
package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki/authority"
)

type Options struct {
	Dir, Listen, IssuerListen, TLSCert, TLSKey string
	UnlockFiles                                map[string]string
}

func Run(ctx context.Context, opts Options, out io.Writer) (result error) {
	if opts.Listen != "off" {
		ap, err := netip.ParseAddrPort(opts.Listen)
		if err != nil || !ap.Addr().IsLoopback() {
			return errors.New("admin requires a loopback IP:port")
		}
	} else if opts.IssuerListen == "" {
		return errors.New("--listen=off requires --issuer-listen")
	}
	if (opts.TLSCert == "") != (opts.TLSKey == "") || opts.TLSCert != "" && opts.IssuerListen == "" {
		return errors.New("issuer TLS requires --issuer-listen, --issuer-tls-cert and --issuer-tls-key")
	}
	if opts.Dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		opts.Dir = filepath.Join(base, "waysplice", "admin")
	}
	ws, err := authority.Open(opts.Dir)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, ws.Close()) }()
	for id, name := range opts.UnlockFiles {
		password, err := os.ReadFile(name)
		if err != nil {
			return fmt.Errorf("unlock %s: %w", id, err)
		}
		line := bytes.TrimSuffix(password, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		err = ws.Unlock(id, string(line))
		clear(password)
		if err != nil {
			return fmt.Errorf("unlock %s: %w", id, err)
		}
	}
	var local net.Listener
	var issuerAddress string
	if opts.Listen != "off" {
		local, err = net.Listen("tcp", opts.Listen)
		if err != nil {
			return err
		}
		defer local.Close()
	}
	var online net.Listener
	if opts.IssuerListen != "" {
		online, err = net.Listen("tcp", opts.IssuerListen)
		if err != nil {
			return err
		}
		defer online.Close()
		scheme := "http"
		if opts.TLSCert != "" {
			cert, err := tls.LoadX509KeyPair(opts.TLSCert, opts.TLSKey)
			if err != nil {
				return err
			}
			online = tls.NewListener(online, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			scheme = "https"
		}
		issuerAddress = scheme + "://" + online.Addr().String()
		if _, err = fmt.Fprintf(out, "waysplice issuer: %s\n", issuerAddress); err != nil {
			return err
		}
	}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := make(chan error, 2)
	var servers []*http.Server
	start := func(listener net.Listener, handler http.Handler) {
		srv := &http.Server{
			Handler: handler, BaseContext: func(net.Listener) context.Context { return serveCtx },
			ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: time.Minute,
		}
		servers = append(servers, srv)
		go func() { ended <- srv.Serve(listener) }()
	}
	if local != nil {
		var token [32]byte
		_, _ = rand.Read(token[:])
		path := filepath.Join(opts.Dir, "admin.token")
		if err := atomicfile.Write(path, fmt.Appendf(nil, "%x\n", token)); err != nil {
			return err
		}
		defer func() { _ = os.Remove(path) }()
		if _, err = fmt.Fprintf(out, "waysplice token file: %s\nwaysplice admin: http://%s\n", path, local.Addr()); err != nil {
			return err
		}
		handler, err := panelHandler(ws.ManagementHandler(token, issuerAddress))
		if err != nil {
			return err
		}
		start(local, handler)
	}
	if online != nil {
		start(online, ws.CertificateHandler())
	}
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-ended:
	}
	cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(context.Background())
	}
	return err
}
