package e2e_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/waysplicegvisor"

	"github.com/stretchr/testify/require"
)

func TestChaosCertificateServiceRecovery(t *testing.T) {
	l := newLab(t)
	var mu sync.Mutex
	lists := make(map[string][]byte)
	var externalDown, meshDown atomic.Bool
	var externalHits, meshHits atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			externalHits.Add(1)
			if externalDown.Load() {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
		} else {
			meshHits.Add(1)
			if meshDown.Load() {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
		}
		mu.Lock()
		data := lists[r.URL.Path]
		mu.Unlock()
		if len(data) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write(data)
	}
	external := testutil.HTTPS(t, http.HandlerFunc(handler))
	meshBase := "http://10.13.0.2:8080"
	l.root.CRLURLs = []string{meshBase + "/root", external.URL + "/root"}
	template := *l.issuer.Chain[0]
	// Replace the distribution point while preserving the cluster scope extension.
	template.ExtraExtensions = nil
	for _, extension := range l.issuer.Chain[0].Extensions {
		if !extension.Id.Equal([]int{2, 5, 29, 31}) {
			template.ExtraExtensions = append(template.ExtraExtensions, extension)
		}
	}
	template.CRLDistributionPoints = l.root.CRLURLs
	der, err := x509.CreateCertificate(rand.Reader, &template, l.root.Chain[0], l.issuer.Chain[0].PublicKey, l.root.Signer)
	require.NoError(t, err)
	l.issuer.Chain[0], err = x509.ParseCertificate(der)
	require.NoError(t, err)
	l.issuer.CRLURLs = []string{meshBase + "/cluster", external.URL + "/cluster"}
	publish := func(number int64, expired bool) {
		t.Helper()
		for path, issuer := range map[string]pki.Issuer{"/root": l.root, "/cluster": l.issuer} {
			next := time.Now().Add(time.Hour)
			if expired {
				next = time.Now().Add(-time.Minute)
			}
			der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: next}, issuer.Chain[0], issuer.Signer)
			require.NoError(t, err)
			mu.Lock()
			lists[path] = der
			mu.Unlock()
		}
	}
	publish(1, false)
	a := l.host("wan", "192.0.2.1", "", "udp", true)
	b := l.host("wan", "192.0.2.2", "", "udp", true)
	l.top.Members[b.index].RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	var clientNetwork *waysplicegvisor.Network
	var meshDials atomic.Int32
	a.options.Auth.DialMeshTCP = func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
		if meshDown.Load() {
			return nil, pkihttp.ErrMeshUnavailable
		}
		meshDials.Add(1)
		return clientNetwork.DialTCP(ctx, address)
	}
	for _, h := range []*host{a, b} {
		h.options.Auth.AllowUnknownRevocation = false
		physical := h.options.Transport.DialTCP
		h.options.Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == external.Listener.Addr().String() {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			return physical(ctx, network, address)
		}
	}
	l.start()
	require.Eventually(t, func() bool { return a.node.ControlStatus().Ready && b.node.ControlStatus().Ready }, 5*time.Second, 10*time.Millisecond)
	require.Positive(t, externalHits.Load(), "bootstrap must use external HTTPS")
	require.Zero(t, meshHits.Load())
	require.Zero(t, meshDials.Load(), "bootstrap must not dial the mesh")
	clientNetwork, err = waysplicegvisor.NewNetwork(a.node, waysplicegvisor.Options{}, waysplice.RouteTable{})
	require.NoError(t, err)
	t.Cleanup(clientNetwork.Close)
	serverNetwork, err := waysplicegvisor.NewNetwork(b.node, waysplicegvisor.Options{}, waysplice.RouteTable{})
	require.NoError(t, err)
	t.Cleanup(serverNetwork.Close)
	listener, err := serverNetwork.ListenTCP(netip.MustParseAddrPort("10.13.0.2:8080"))
	require.NoError(t, err)
	server := &http.Server{Handler: http.HandlerFunc(handler), ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	beforeDial := meshDials.Load()
	dialContext, cancelDial := context.WithTimeout(t.Context(), 250*time.Millisecond)
	conn, dialErr := a.node.DialCertificateTCP(dialContext, netip.MustParseAddrPort("10.13.0.2:8080"))
	cancelDial()
	if conn != nil {
		conn.Close()
	}
	require.ErrorIs(t, dialErr, pkihttp.ErrMeshUnavailable, "HTTP must not initiate authentication")
	require.Equal(t, beforeDial, meshDials.Load())
	l.connect(a, b, "udp")
	dials := meshDials.Load()
	_, err = a.node.DialCertificateTCP(t.Context(), netip.MustParseAddrPort("192.0.2.2:8080"))
	require.ErrorIs(t, err, pkihttp.ErrMeshUnavailable)
	require.Equal(t, dials, meshDials.Load())
	before := externalHits.Load()
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.True(t, a.node.ControlStatus().Ready)
	require.Positive(t, meshHits.Load(), "review should reuse the authenticated mesh path")
	require.Equal(t, before, externalHits.Load())
	meshDown.Store(true)
	publish(2, true)
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.False(t, a.node.ControlStatus().Ready, "expired responses must withdraw local readiness")
	externalDown.Store(true)
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.False(t, a.node.ControlStatus().Ready)
	publish(3, false)
	externalDown.Store(false)
	before = externalHits.Load()
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.NoError(t, b.node.Revalidate(t.Context()))
	require.True(t, a.node.ControlStatus().Ready)
	require.True(t, b.node.ControlStatus().Ready)
	require.Greater(t, externalHits.Load(), before, "recovery must not require mesh admission")
	meshDown.Store(false)
	l.connect(a, b, "udp")
	before = meshHits.Load()
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.Greater(t, meshHits.Load(), before)
	for _, status := range a.node.RevocationStatus() {
		require.True(t, strings.HasPrefix(status.URL, meshBase))
		require.Equal(t, "3", status.Number)
	}
}
