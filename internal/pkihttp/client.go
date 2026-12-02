package pkihttp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// ResponseError preserves the HTTP status for renewal recovery decisions.
type ResponseError struct {
	Path string
	Code int
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("%s: HTTP %d %s", e.Path, e.Code, http.StatusText(e.Code))
}

var ErrMeshUnavailable = errors.New("certificate service mesh path unavailable")

const (
	requestTimeout = 15 * time.Second
	meshTimeout    = 2 * time.Second
)

type ClientOptions struct {
	HostDial func(context.Context, string, string) (net.Conn, error)
	MeshDial func(context.Context, netip.AddrPort) (net.Conn, error)
	RootCA   *x509.Certificate
}

type certificateTransport struct {
	host, mesh *http.Transport
	meshDial   func(context.Context, netip.AddrPort) (net.Conn, error)
}

func NewClient(options ClientOptions) *http.Client {
	var roots *x509.CertPool
	if options.RootCA != nil {
		roots, _ = x509.SystemCertPool()
		if roots == nil {
			roots = x509.NewCertPool()
		}
		roots.AddCert(options.RootCA)
	}
	transport := &certificateTransport{
		host:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10},
		mesh:     &http.Transport{IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10},
		meshDial: options.MeshDial,
	}
	hostDial := options.HostDial
	if hostDial == nil {
		hostDial = (&net.Dialer{}).DialContext
	}
	// Transport can keep a dial alive after the originating request is canceled.
	transport.host.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, requestTimeout)
		defer cancel()
		return hostDial(ctx, network, address)
	}
	transport.mesh.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, meshTimeout)
		defer cancel()
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		return transport.meshDial(ctx, ap)
	}
	return &http.Client{
		Transport: transport, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (t *certificateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !pki.ValidCRLURL(req.URL.String()) {
		return nil, errors.New("invalid certificate service URL")
	}
	if req.URL.Scheme == "https" {
		return t.host.RoundTrip(req)
	}
	if t.meshDial == nil {
		return nil, ErrMeshUnavailable
	}
	ctx, cancel := context.WithTimeout(req.Context(), meshTimeout)
	response, err := t.mesh.RoundTrip(req.Clone(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error { defer b.cancel(); return b.ReadCloser.Close() }

func (t *certificateTransport) CloseIdleConnections() {
	t.host.CloseIdleConnections()
	t.mesh.CloseIdleConnections()
}

// AttemptContext reserves part of the remaining deadline for later endpoints.
func AttemptContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	budget := requestTimeout
	if deadline, ok := ctx.Deadline(); ok {
		budget = time.Until(deadline) / time.Duration(remaining)
	}
	return context.WithTimeout(ctx, budget)
}

func post(ctx context.Context, client *http.Client, url string, payload []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &ResponseError{Path: req.URL.Path, Code: resp.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessage+1))
	if len(data) > MaxMessage {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", req.URL.Path, MaxMessage)
	}
	return data, err
}

// Renew completes a fresh challenge and proof at each attempted entrypoint.
func Renew(ctx context.Context, client *http.Client, bases []string, binding Binding, identity tls.Certificate) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	node := identity.Certificate[0]
	binding.Node = Digest(node)
	var lastErr error
	var selected string
	for i, base := range bases {
		selected = base
		attempt, stop := AttemptContext(ctx, len(bases)-i)
		data, err := post(attempt, client, base+"/v1/challenge", nil)
		var csr, payload []byte
		var challenge string
		if err == nil && (json.Unmarshal(data, &challenge) != nil || challenge == "") {
			err = errors.New("invalid issuer challenge")
		}
		if err == nil {
			binding.Challenge = challenge
			csr, err = binding.Sign(identity.PrivateKey.(crypto.Signer))
		}
		if err == nil {
			payload, err = json.Marshal(Request{Node: node, CSR: csr})
		}
		if err == nil {
			data, err = post(attempt, client, base+"/v1/renew/"+binding.Role, payload)
		}
		stop()
		if err == nil {
			return data, base, nil
		}
		lastErr = err
		var response *ResponseError
		if ctx.Err() != nil || errors.As(err, &response) && response.Code < 500 && response.Code != http.StatusRequestTimeout && response.Code != http.StatusTooManyRequests {
			break
		}
	}
	return nil, selected, lastErr
}
