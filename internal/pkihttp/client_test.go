package pkihttp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestCertificateTransportIsolation(t *testing.T) {
	var hostDials, meshDials atomic.Int32
	mesh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://example.org", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "mesh")
	}))
	defer mesh.Close()
	allowed := netip.MustParseAddrPort("10.13.0.2:8080")
	client := NewClient(ClientOptions{
		HostDial: func(context.Context, string, string) (net.Conn, error) {
			hostDials.Add(1)
			return nil, ErrMeshUnavailable
		},
		MeshDial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			meshDials.Add(1)
			if address != allowed {
				return nil, ErrMeshUnavailable
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", mesh.Listener.Addr().String())
		},
	})
	defer client.CloseIdleConnections()
	for _, path := range []string{"/", "/redirect"} {
		res, err := client.Get("http://" + allowed.String() + path)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		if path == "/redirect" {
			require.Equal(t, http.StatusFound, res.StatusCode)
		}
	}
	for _, address := range []string{"http://mesh.example/", "http://10.14.0.2:8080/", "http://127.0.0.1/"} {
		res, err := client.Get(address)
		if res != nil {
			require.NoError(t, res.Body.Close())
		}
		require.Error(t, err)
	}
	require.Zero(t, hostDials.Load(), "HTTP and redirects must never reach the host dialer")
	require.Positive(t, meshDials.Load())
	externalOnly := NewClient(ClientOptions{HostDial: func(context.Context, string, string) (net.Conn, error) {
		hostDials.Add(1)
		return nil, ErrMeshUnavailable
	}})
	defer externalOnly.CloseIdleConnections()
	res, err := externalOnly.Get("http://" + allowed.String())
	if res != nil {
		require.NoError(t, res.Body.Close())
	}
	require.ErrorIs(t, err, ErrMeshUnavailable)
	require.Zero(t, hostDials.Load())
}

func TestNormalizeServiceURLs(t *testing.T) {
	urls, err := NormalizeServiceURLs([]string{" http://10.13.0.2:8080/pki/ ", "https://pki.example/prefix/", "http://10.13.0.2:8080/pki"})
	require.NoError(t, err)
	require.Equal(t, []string{"http://10.13.0.2:8080/pki", "https://pki.example/prefix"}, urls)
	for _, raw := range []string{"http://pki.example", "http://[::ffff:10.13.0.2]", "http://10.13.0.2/pki?q=1", "https://user@pki.example", "https://pki.example/#fragment"} {
		_, err = NormalizeServiceURLs([]string{raw})
		require.Error(t, err, raw)
	}
	urls, err = NormalizeServiceURLs([]string{"http://[fd13::2]:8080/pki", "https://192.0.2.2:443/pki"})
	require.NoError(t, err)
	require.Len(t, urls, 2)
}

func TestCertificateHTTPSVerification(t *testing.T) {
	issuer, identity := testRenewalIdentity(t)
	root, rootKey := issuer.Chain[0], issuer.Signer
	leaf, key := identity.Leaf, identity.PrivateKey.(crypto.Signer)
	for _, ipSAN := range []bool{true, false} {
		template := *leaf
		if ipSAN {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, &template, root, key.Public(), rootKey)
		require.NoError(t, err)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		server.StartTLS()
		client := NewClient(ClientOptions{RootCA: root})
		response, err := client.Get(server.URL)
		if ipSAN {
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
		} else {
			require.Error(t, err)
		}
		client.CloseIdleConnections()
		server.Close()
	}
}

func testRenewalIdentity(t *testing.T) (pki.Issuer, tls.Certificate) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	rootKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	root, err := pki.CreateRoot(rootKey, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), MaxPathLen: 1})
	require.NoError(t, err)
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	peer, err := pki.NewPeerID(key.Public())
	require.NoError(t, err)
	issuer := pki.Issuer{Chain: []*x509.Certificate{root}, Signer: rootKey}
	leaf, err := issuer.IssueNode(csr, peer, now, root.NotAfter)
	require.NoError(t, err)
	return issuer, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

func TestRenewalEndpointDenialAndRetry(t *testing.T) {
	issuer, identity := testRenewalIdentity(t)
	var code atomic.Int32
	var mirrorRequests atomic.Int32
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/challenge" {
			_, _ = io.WriteString(w, `"first"`)
			return
		}
		w.WriteHeader(int(code.Load()))
	}))
	defer first.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate[0]})
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorRequests.Add(1)
		if r.URL.Path == "/v1/challenge" {
			_, _ = io.WriteString(w, `"second"`)
			return
		}
		var request Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		_, binding, err := request.Verify(Identity)
		require.NoError(t, err)
		require.Equal(t, "second", binding.Challenge)
		_, _ = w.Write(certificate)
	}))
	defer mirror.Close()
	bases := []string{first.URL, mirror.URL}
	binding := Binding{Role: Identity, Authority: Digest(issuer.Chain[0].Raw), Target: Digest(identity.Certificate[0])}
	code.Store(http.StatusForbidden)
	_, selected, err := Renew(t.Context(), first.Client(), bases, binding, identity)
	var denial *ResponseError
	require.ErrorAs(t, err, &denial)
	require.Equal(t, http.StatusForbidden, denial.Code)
	require.Equal(t, first.URL, selected)
	require.Zero(t, mirrorRequests.Load(), "explicit denial must not be bypassed")
	code.Store(http.StatusServiceUnavailable)
	response, selected, err := Renew(t.Context(), first.Client(), bases, binding, identity)
	require.NoError(t, err)
	require.Equal(t, mirror.URL, selected)
	require.Equal(t, certificate, response)
	require.EqualValues(t, 2, mirrorRequests.Load())
}

func TestCertificateDialCancellation(t *testing.T) {
	for _, address := range []string{"http://10.13.0.2:8080", "https://pki.example"} {
		t.Run(address, func(t *testing.T) {
			contexts := make(chan context.Context, 1)
			finished := make(chan struct{})
			wait := func(ctx context.Context) error {
				contexts <- ctx
				<-ctx.Done()
				close(finished)
				return ctx.Err()
			}
			client := NewClient(ClientOptions{
				HostDial: func(ctx context.Context, _, _ string) (net.Conn, error) { return nil, wait(ctx) },
				MeshDial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) { return nil, wait(ctx) },
			})
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
			require.NoError(t, err)
			response, err := client.Do(req)
			if response != nil {
				response.Body.Close()
			}
			require.ErrorIs(t, err, context.DeadlineExceeded)
			var dialContext context.Context
			select {
			case dialContext = <-contexts:
			case <-time.After(time.Second):
				t.Fatal("dial did not start")
			}
			_, bounded := dialContext.Deadline()
			require.True(t, bounded, "pooled dials must keep a deadline after request cancellation")
			if req.URL.Scheme == "https" {
				client.CloseIdleConnections()
			}
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Fatal("canceled request left a dial running")
			}
		})
	}
}
