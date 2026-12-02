package waysplice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

// Stop a CRL response during review while a new handshake tries to use the old identity.
func TestChaosIdentityIssuerWithdrawal(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	type response struct {
		der  []byte
		wait <-chan struct{}
	}
	var mu sync.Mutex
	replies := make(map[string]response)
	downloading := map[string]chan struct{}{"/identity": make(chan struct{}, 1), "/root": make(chan struct{}, 1)}
	server := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		res := replies[r.URL.Path]
		mu.Unlock()
		if res.wait != nil {
			select {
			case downloading[r.URL.Path] <- struct{}{}:
			default:
			}
			select {
			case <-res.wait:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Cache-Control", "private, max-age=60")
		_, _ = w.Write(res.der)
	}))
	f.root.CRLURLs = []string{server.URL + "/root"}
	now := time.Now().UTC().Truncate(time.Second)
	cluster := *f.ca
	cluster.ExtraExtensions = f.ca.Extensions
	cluster.CRLDistributionPoints = f.root.CRLURLs
	der, err := x509.CreateCertificate(rand.Reader, &cluster, f.root.Chain[0], f.key.Public(), f.root.Signer)
	require.NoError(t, err)
	f.ca, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	grantCA := pki.Issuer{Chain: []*x509.Certificate{f.ca, f.root.Chain[0]}, Signer: f.key, CRLURLs: []string{server.URL + "/cluster"}}
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	inter, err := f.root.IssueCA(csr, pki.CAProfile{Subject: pkix.Name{CommonName: "identity intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
	require.NoError(t, err)
	identityCA := pki.Issuer{Chain: []*x509.Certificate{inter, f.root.Chain[0]}, Signer: key, CRLURLs: []string{server.URL + "/identity"}}
	publish := func(path string, ca pki.Issuer, number int64, revoked *big.Int, wait <-chan struct{}) {
		list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
		if revoked != nil {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: revoked, RevocationTime: now}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, list, ca.Chain[0], ca.Signer)
		require.NoError(t, err)
		mu.Lock()
		replies[path] = response{der, wait}
		mu.Unlock()
	}
	publish("/root", f.root, 1, nil, nil)
	firstDownload := make(chan struct{})
	allowFirst := sync.OnceFunc(func() { close(firstDownload) })
	defer allowFirst()
	publish("/identity", identityCA, 1, nil, firstDownload)
	publish("/cluster", grantCA, 1, nil, nil)
	for i, ip := range f.ips {
		key := labKey(ip)
		csr, err := pki.CreateCSR(key, pkix.Name{})
		require.NoError(t, err)
		id := labPeer(ip)
		address := labAddresses(ip)
		grant, err := grantCA.IssueGrant(csr, pki.Enrollment{Scope: pki.Scope{Network: "lab"}, IPv4: ip, IPv6: address.IPv6, PublicKeyHash: id, NotBefore: now, NotAfter: now.Add(time.Hour / 2)})
		require.NoError(t, err)
		ca := f.root
		if i == 1 {
			ca = identityCA
		}
		leaf, err := ca.IssueNode(csr, id, now, now.Add(time.Hour/2))
		require.NoError(t, err)
		auth := &f.opts[i].Auth
		auth.AllowUnknownRevocation = false
		auth.ClusterCA = f.ca
		auth.Certificates.Grant = [][]byte{grant.Raw, f.ca.Raw}
		auth.Certificates.Node.Certificate = [][]byte{leaf.Raw}
		if i == 1 {
			auth.Certificates.Node.Certificate = append(auth.Certificates.Node.Certificate, inter.Raw)
		}
		auth.Certificates.Node.Leaf = leaf
	}
	f.start()
	gateway, target, healthy := f.nodes[0], f.nodes[1], f.nodes[2]
	select {
	case <-downloading["/identity"]:
	case <-time.After(3 * time.Second):
		t.Fatal("identity CRL was not requested")
	}
	require.False(t, target.ControlStatus().Ready)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	_, err = gateway.ConnectEndpoint(ctx, f.cfg.Members[1].Endpoints[0])
	cancel()
	require.Error(t, err)
	allowFirst()
	require.Eventually(t, func() bool {
		return gateway.ControlStatus().Ready && target.ControlStatus().Ready && healthy.ControlStatus().Ready
	}, 3*time.Second, 10*time.Millisecond)
	for _, peer := range []*Node{target, healthy} {
		require.NoError(t, gateway.ConnectPeer(t.Context(), peer.Addresses().IPv4))
	}
	invalidIssuer := *inter
	invalidIssuer.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	invalidDER, err := x509.CreateCertificate(rand.Reader, &invalidIssuer, f.root.Chain[0], inter.PublicKey, f.root.Signer)
	require.NoError(t, err)
	invalid := f.opts[1].Auth.Certificates
	invalid.Node.Certificate = [][]byte{invalid.Node.Certificate[0], invalidDER}
	previous := target.cred.Load()
	reloaded := make(chan error, 1)
	go func() { reloaded <- target.ReloadCertificates(t.Context(), invalid) }()
	session := gateway.preferredSession(target.id, false)
	require.NotNil(t, session)
	pong, err := session.request(t.Context(), opPing, []byte("during reload"), 32)
	require.NoError(t, err)
	require.Equal(t, "during reload", string(pong))
	require.Error(t, <-reloaded)
	require.Same(t, previous, target.cred.Load())
	nodeCSR, err := pki.CreateCSR(labKey(f.ips[1]), pkix.Name{})
	require.NoError(t, err)
	renewed, err := identityCA.IssueNode(nodeCSR, target.id, now, now.Add(time.Hour/2))
	require.NoError(t, err)
	replacement := f.opts[1].Auth.Certificates
	replacement.Node.Certificate = [][]byte{renewed.Raw, inter.Raw}
	require.NoError(t, target.ReloadCertificates(t.Context(), replacement))
	require.Equal(t, renewed.SerialNumber, target.cred.Load().nodeChain[0].SerialNumber)
	intro := target.localIntroduction(target.policy.Load()).record
	_, _, err = gateway.verifyIntroduction(t.Context(), gateway.policy.Load(), intro, nil)
	require.NoError(t, err)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	publish("/root", f.root, 2, inter.SerialNumber, release)
	reviewed := make(chan error, 1)
	go func() { reviewed <- gateway.Revalidate(t.Context()) }()
	select {
	case <-downloading["/root"]:
	case <-time.After(2 * time.Second):
		t.Fatal("review did not fetch root CRL")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 200*time.Millisecond)
	_, err = gateway.dialTransport(ctx, target.id, f.cfg.Members[1].Endpoints[0])
	cancel()
	require.Error(t, err)
	unblock()
	require.NoError(t, <-reviewed)
	require.Eventually(t, func() bool {
		_, bad := gateway.PreferredPath(target.id)
		_, good := gateway.PreferredPath(healthy.id)
		return !bad && good
	}, 3*time.Second, 10*time.Millisecond)
	_, _, err = gateway.verifyIntroduction(t.Context(), gateway.policy.Load(), intro, nil)
	require.Error(t, err)
}
