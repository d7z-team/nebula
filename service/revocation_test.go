package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func signedList(t *testing.T, issuer pki.Issuer, number int64, end time.Time, serials ...*big.Int) []byte {
	t.Helper()
	start := time.Now().Add(-time.Hour)
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: start, NextUpdate: end}
	for _, serial := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: start})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, issuer.Chain[0], issuer.Signer)
	require.NoError(t, err)
	return der
}

func writePEM(t *testing.T, path, kind string, certs ...[]byte) {
	t.Helper()
	var buf bytes.Buffer
	for _, der := range certs {
		require.NoError(t, pem.Encode(&buf, &pem.Block{Type: kind, Bytes: der}))
	}
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
}

func TestCRLRecoveryAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	root, site, err := demo.NewIssuers()
	require.NoError(t, err)
	opts, err := demo.NodeOptionsWithIssuers(root, site, demo.NewHost(1))
	require.NoError(t, err)
	var body atomic.Value
	var requests atomic.Int32
	end := time.Now().Add(time.Hour)
	initial := signedList(t, root, 1, end)
	newer := signedList(t, root, 2, end, site.Chain[0].SerialNumber)
	body.Store(initial)
	server := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); _, _ = w.Write(body.Load().([]byte)) }))
	defer server.Close()
	c := config{opts: opts[0], settings: &settings{path: filepath.Join(dir, "node.yml")}}
	c.Revocation = deploycfg.Revocation{CacheDir: filepath.Join(dir, "state"), Interval: time.Hour}
	fp := pkihttp.Fingerprint(root.Chain[0].Raw)
	c.issuerRules = map[string]deploycfg.IssuerRule{fp: {Service: &server.URL, MinNumber: "1"}}
	var controlled atomic.Int32
	c.host.SocketControl = func(string, string, syscall.RawConn) error { controlled.Add(1); return nil }
	var diagnostics bytes.Buffer
	c.logger = log.New(&diagnostics, "", 0)
	_, err = c.openRevocations(t.Context(), true)
	require.NoError(t, err)
	require.Contains(t, diagnostics.String(), "remote download required")
	require.Zero(t, requests.Load())
	require.Zero(t, controlled.Load())
	require.NoDirExists(t, filepath.Join(dir, "state"))
	body.Store(signedList(t, root, 0, end))
	_, err = c.openRevocations(t.Context(), false)
	require.ErrorContains(t, err, "below configured minimum")
	body.Store(initial)
	r, err := c.openRevocations(t.Context(), false)
	require.NoError(t, err)
	require.Positive(t, controlled.Load())
	s := r.sources[0]
	client := pkihttp.NewClient(c.hostDialer().DialContext)
	defer client.CloseIdleConnections()
	update := func() error {
		data, err := pkihttp.FetchCRL(t.Context(), client, s.URL)
		if err != nil {
			return err
		}
		return s.install(data, false)
	}
	body.Store(newer)
	require.NoError(t, update())
	require.True(t, r.publish())
	check := waysplice.ChainCheck{Chain: site.Chain}
	_, err = r.check(t.Context(), check)
	require.ErrorContains(t, err, "revoked certificate")
	// An identically numbered certificate issued by another CA is independent.
	_, err = r.check(t.Context(), waysplice.ChainCheck{Chain: []*x509.Certificate{site.Chain[0], site.Chain[0]}})
	require.NoError(t, err)
	for _, bad := range [][]byte{initial, signedList(t, root, 3, end), signedList(t, site, 3, end), signedList(t, root, 3, time.Now().Add(-time.Minute)), []byte("incomplete")} {
		body.Store(bad)
		require.Error(t, update())
		require.False(t, r.publish())
	}
	later := end.Add(time.Hour).UTC().Truncate(time.Second)
	body.Store(signedList(t, root, 3, end, site.Chain[0].SerialNumber))
	require.NoError(t, update())
	require.False(t, r.publish())
	body.Store(signedList(t, root, 4, later, site.Chain[0].SerialNumber))
	require.NoError(t, update())
	require.True(t, r.publish())
	nodeCert, err := x509.ParseCertificate(opts[0].Auth.Certificates.Node.Certificate[0])
	require.NoError(t, err)
	valid := waysplice.ChainCheck{Chain: []*x509.Certificate{nodeCert, root.Chain[0]}}
	until, err := r.check(t.Context(), valid)
	require.NoError(t, err)
	require.Equal(t, later, until)
	body.Store(signedList(t, root, 4, later))
	require.ErrorContains(t, update(), "conflicting number")
	server.Close()
	restarted, err := c.openRevocations(t.Context(), false)
	require.NoError(t, err)
	_, err = restarted.check(t.Context(), check)
	require.ErrorContains(t, err, "revoked certificate")
	c.issuerRules[fp] = deploycfg.IssuerRule{Service: &server.URL, MinNumber: "5"}
	_, err = c.openRevocations(t.Context(), false)
	require.ErrorContains(t, err, "initial CRL")
	expired := signedList(t, root, 5, time.Now().Add(-time.Minute), site.Chain[0].SerialNumber)
	require.NoError(t, os.WriteFile(s.cache, expired, 0o600))
	_, err = c.openRevocations(t.Context(), false)
	require.ErrorContains(t, err, "initial CRL")
	offline, err := c.openRevocations(t.Context(), true)
	require.NoError(t, err)
	_, err = offline.check(t.Context(), check)
	require.ErrorContains(t, err, "revoked certificate")
	require.Contains(t, diagnostics.String(), "expired")
	// An expired, already accepted list cannot gain a new lifetime through replay.
	require.NoError(t, s.install(expired, true))
	require.True(t, r.publish())
	require.ErrorContains(t, s.install(expired, false), "update window")
	_, err = r.check(t.Context(), valid)
	require.ErrorContains(t, err, "no current CRL")
	_, err = r.check(t.Context(), waysplice.ChainCheck{Chain: []*x509.Certificate{site.Chain[0], site.Chain[0]}})
	require.NoError(t, err)
}

func TestStartupCRLPoll(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	root, cluster, err := demo.NewIssuers()
	require.NoError(t, err)
	opts, err := demo.NodeOptionsWithIssuers(root, cluster, demo.NewHost(1))
	require.NoError(t, err)
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))

	end := time.Now().Add(time.Hour)
	list := signedList(t, root, 1, end)
	clusterList := signedList(t, cluster, 1, end)
	var requests, clusterRequests atomic.Int32
	var unavailable atomic.Bool
	server := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/crls/"+pkihttp.Fingerprint(cluster.Chain[0].Raw) {
			clusterRequests.Add(1)
			_, _ = w.Write(clusterList)
			return
		}
		requests.Add(1)
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(list)
	}))
	defer server.Close()
	path := filepath.Join(dir, "node.yml")
	config := fmt.Sprintf("transport: {listen: {tcp: ['127.0.0.1:0']}}\npki:\n  service: %s\n  issuers_file: issuers.yml\nrevocation:\n  interval: 1h\n", server.URL)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "issuers.yml"), fmt.Appendf(nil, "%s: {service: ''}\n", pkihttp.Fingerprint(cluster.Chain[0].Raw)), 0o600))
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	ctx := t.Context()
	s, err := Start(ctx, path, Options{StateDir: state})
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	snapshot, err := s.Status(ctx, netip.Addr{})
	require.NoError(t, err)
	require.Len(t, snapshot.CRLs, 1)
	require.False(t, snapshot.CRLs[0].Pending)
	require.EqualValues(t, 1, requests.Load())
	cached, err := os.ReadDir(filepath.Join(state, "crl"))
	require.NoError(t, err)
	require.Len(t, cached, 1)
	report, err := s.Reload(ctx)
	require.NoError(t, err)
	require.Empty(t, report.Restart)
	require.Equal(t, 1, report.Started)
	require.Eventually(t, func() bool {
		status, e := s.Status(ctx, netip.Addr{})
		return e == nil && !status.CRLs[0].Pending
	}, 3*time.Second, 5*time.Millisecond)
	require.EqualValues(t, 2, requests.Load())
	require.NoError(t, s.Close())

	// On restart the root has a valid cache but its server is offline. The
	// newly configured cluster issuer must still be fetched before readiness.
	unavailable.Store(true)
	config = strings.Replace(config, "  issuers_file: issuers.yml\n", "", 1) + fmt.Sprintf("  cache_dir: %q\n", filepath.Join(state, "crl"))
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	warm, err := Start(ctx, path, Options{StateDir: dir})
	require.NoError(t, err)
	defer func() { require.NoError(t, warm.Close()) }()
	require.Eventually(t, func() bool {
		status, e := warm.Status(ctx, netip.Addr{})
		return e == nil && status.Node.Ready && len(status.CRLs) == 2 && status.CRLs[0].State == "valid" &&
			status.CRLs[1].State == "valid" && !status.CRLs[1].Pending &&
			(strings.Contains(status.CRLs[0].LastError, "503") || strings.Contains(status.CRLs[1].LastError, "503"))
	}, 3*time.Second, 5*time.Millisecond)
	require.EqualValues(t, 3, requests.Load())
	require.EqualValues(t, 1, clusterRequests.Load())
}

func TestSupplementalCRLRevalidatesSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	root, issuer, err := demo.NewIssuers()
	require.NoError(t, err)
	hosts := []demo.Host{demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)}
	opts, err := demo.NodeOptionsWithIssuers(root, issuer, hosts...)
	require.NoError(t, err)
	target := hosts[2]
	dir := t.TempDir()
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	caCSR, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	siteCert, err := issuer.IssueCA(caCSR, pki.CAProfile{Subject: pkix.Name{CommonName: "Extra site"}, Scope: &pki.Scope{Network: "demo"}, PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}, NotBefore: issuer.Chain[0].NotBefore, NotAfter: issuer.Chain[0].NotAfter}, sha256.Sum256(caCSR.RawSubjectPublicKeyInfo))
	require.NoError(t, err)
	site := pki.Issuer{Chain: append([]*x509.Certificate{siteCert}, issuer.Chain...), Signer: key}
	targetCSR, err := pki.CreateCSR(opts[2].Auth.Certificates.Node.PrivateKey.(crypto.Signer), pkix.Name{})
	require.NoError(t, err)
	enrollment, err := demo.Enrollment(targetCSR.PublicKey, target.IPv4, target.IPv6, nil)
	require.NoError(t, err)
	leaf, err := site.IssueGrant(targetCSR, enrollment)
	require.NoError(t, err)
	t.Run("new grant issuer requires new service resolution", func(t *testing.T) {
		deployment := t.TempDir()
		require.NoError(t, demo.WriteCredentials(deployment, opts[2].Auth))
		path := filepath.Join(deployment, "node.yml")
		require.NoError(t, os.WriteFile(path, []byte("pki: {service: https://pki.example, issuers_file: issuers.yml}\ntransport: {listen: {tcp: ['127.0.0.1:0']}}\n"), 0o600))
		// Both original issuers are offline. The new site's CRL would use the default service.
		rules := fmt.Sprintf("%s: {service: ''}\n%s: {service: ''}\n", pkihttp.Fingerprint(root.Chain[0].Raw), pkihttp.Fingerprint(issuer.Chain[0].Raw))
		require.NoError(t, os.WriteFile(filepath.Join(deployment, "issuers.yml"), []byte(rules), 0o600))
		svc, err := Start(t.Context(), path, Options{})
		require.NoError(t, err)
		defer func() { require.NoError(t, svc.Close()) }()
		writePEM(t, filepath.Join(deployment, "pki", "grant.pem"), "CERTIFICATE", leaf.Raw, siteCert.Raw, issuer.Chain[0].Raw)
		report, err := svc.Reload(t.Context())
		require.NoError(t, err)
		require.Contains(t, strings.Join(report.Failed, " "), "restart to change the grant issuer chain")
	})
	opts[2].Auth.Certificates.Grant = [][]byte{leaf.Raw, siteCert.Raw, issuer.Chain[0].Raw}
	writePEM(t, filepath.Join(dir, "site.pem"), "CERTIFICATE", siteCert.Raw)
	c := config{opts: opts[0], settings: &settings{path: filepath.Join(dir, "node.yml")}}
	end := time.Now().Add(time.Hour)
	initialPoll := signedList(t, site, 2, end)
	newer := signedList(t, site, 3, end, leaf.SerialNumber)
	var requests atomic.Int32
	release := make(chan struct{})
	server := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch requests.Add(1) {
		case 1:
			_, _ = w.Write(initialPoll)
			return
		case 2:
			select {
			case <-release:
			case <-req.Context().Done():
				return
			}
		}
		_, _ = w.Write(newer)
	}))
	defer server.Close()
	c.Revocation = deploycfg.Revocation{CacheDir: dir, Interval: time.Hour}
	c.issuerRules = map[string]deploycfg.IssuerRule{pkihttp.Fingerprint(siteCert.Raw): {Certificate: "site.pem", Service: &server.URL}}
	c.cluster, err = pki.ReadClusterCA(opts[0].Auth.ClusterCA)
	require.NoError(t, err)
	c.Interface.Mode = "external"
	c.logger = log.New(io.Discard, "", 0)
	r, err := c.openRevocations(ctx, false)
	require.NoError(t, err)
	_, err = r.check(ctx, waysplice.ChainCheck{Chain: append([]*x509.Certificate{leaf}, site.Chain...)})
	require.ErrorContains(t, err, "no current CRL")
	opts[0].Auth.CheckChain = r.check
	nodes, err := demo.Listen(ctx, "tcp", opts)
	require.NoError(t, err)
	for _, node := range nodes {
		t.Cleanup(func() { node.Close() })
	}
	for _, n := range nodes {
		require.NoError(t, n.Start())
	}

	svc := Service{ctx: ctx, node: nodes[0], requests: make(chan managementRequest)}
	done := make(chan error, 1)

	go func() { done <- c.monitor(ctx, nodes[0], r, svc.requests) }()
	defer func() { cancel(); require.ErrorIs(t, <-done, context.Canceled) }()
	require.Eventually(t, func() bool {
		s, err := svc.Status(ctx, netip.Addr{})
		return err == nil && s.CRLs[0].Number == "2"
	}, 3*time.Second, 5*time.Millisecond)
	require.NoError(t, nodes[0].ConnectPeerID(ctx, target.ID))
	require.NoError(t, os.WriteFile(c.path, []byte("revocation: {}\n"), 0o600))
	report, err := svc.Reload(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, report.Started)
	require.Zero(t, report.Inflight)
	report, err = svc.Reload(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, report.Inflight)
	require.Zero(t, report.Started)
	require.True(t, report.CRLs[0].Pending)
	_, ok := nodes[0].PreferredPath(target.ID)
	require.True(t, ok)
	close(release)
	require.Eventually(t, func() bool { _, ok := nodes[0].PreferredPath(target.ID); return !ok }, 3*time.Second, 5*time.Millisecond)
	require.EqualValues(t, 2, requests.Load())
	require.Error(t, nodes[0].ConnectPeerID(ctx, target.ID))
	// Reload the manual policy even though the independent credential reload fails.
	manualGrant, err := issuer.IssueGrant(targetCSR, enrollment)
	require.NoError(t, err)
	writePEM(t, c.resolve("grant.pem"), "CERTIFICATE", manualGrant.Raw)
	manual := func(yaml string) {
		require.NoError(t, os.WriteFile(c.path, []byte(yaml), 0o600))
		_, e := svc.Reload(ctx)
		require.NoError(t, e)
	}
	manual("revocation:\n  deny_certificates:\n    - grant.pem\n")
	oldGrant := waysplice.ChainCheck{Member: target.ID, Chain: append([]*x509.Certificate{manualGrant}, issuer.Chain...)}
	_, err = r.check(ctx, oldGrant)
	require.ErrorContains(t, err, "revoked certificate")

	// A renewed certificate with the same public key has a different DER identity.
	renewed, err := issuer.IssueGrant(targetCSR, enrollment)
	require.NoError(t, err)
	check := waysplice.ChainCheck{Member: target.ID, Chain: append([]*x509.Certificate{renewed}, issuer.Chain...)}
	_, err = r.check(ctx, check)
	require.NoError(t, err)
	manual(fmt.Sprintf("revocation:\n  deny_peers:\n    - %q\n", target.ID.String()))
	_, err = r.check(ctx, check)
	require.ErrorContains(t, err, "revoked peer")
}
