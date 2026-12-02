package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

// Drop one successful response between a TLS proxy and its plain HTTP backend.
// The real service must still renew both leaves, including across a process restart.
func TestChaosRenewalThroughProxy(t *testing.T) {
	if path := os.Getenv("WAYSPLICE_TEST_RENEWAL_DEPLOYMENT"); path != "" {
		pool := x509.NewCertPool()
		ca, err := os.ReadFile(filepath.Join(filepath.Dir(path), "https.pem"))
		require.NoError(t, err)
		require.True(t, pool.AppendCertsFromPEM(ca))
		x509.SetFallbackRoots(pool)
		svc, err := service.Start(t.Context(), path, service.Options{})
		require.NoError(t, err)
		defer func() { require.NoError(t, svc.Close()) }()
		before, err := os.ReadFile(filepath.Join(filepath.Dir(path), "initial.pem"))
		require.NoError(t, err)
		old, err := pki.ParseCertificatesPEM(before)
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			status, err := svc.Status(t.Context(), netip.Addr{})
			if err != nil || len(status.CRLs) != 3 || len(status.Renewals) != 2 || !status.Node.GrantExpires.After(old[0].NotAfter) {
				return false
			}
			return status.Node.Ready && status.Node.NodeExpires.After(old[0].NotAfter)
		}, 25*time.Second, 20*time.Millisecond)
		return
	}
	w := testWorkspace(t)
	backend := httptest.NewServer(w.CertificateHandler())
	defer backend.Close()
	upstream, err := url.Parse(backend.URL)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	var dropped atomic.Bool
	proxy.ModifyResponse = func(res *http.Response) error {
		if res.StatusCode == 200 && res.Request.URL.Path == "/v1/renew/identity" && dropped.CompareAndSwap(false, true) {
			return errors.New("simulated loss of committed identity response")
		}
		return nil
	}
	front := httptest.NewTLSServer(http.StripPrefix("/issuer", proxy))
	defer front.Close()
	base := front.URL + "/issuer"
	mirror := httptest.NewTLSServer(http.StripPrefix("/issuer", w.CertificateHandler()))
	defer mirror.Close()
	bases := []string{"http://10.13.0.2:8080", base, mirror.URL + "/issuer"}
	var parent pki.Issuer
	var ca []pki.Issuer
	now := time.Now().UTC().Truncate(time.Second)
	for _, input := range []authorityInput{{ID: "root"}, {ID: "cluster", Parent: "root", Network: "lab", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}}, {ID: "identity-ca", Parent: "root", IdentityCA: true}} {
		if input.Parent != "" {
			parent = ca[0]
		}
		key, err := pki.GenerateKey("ed25519")
		require.NoError(t, err)
		cert, err := createCA(key, input, parent, now.Add(-24*time.Hour))
		require.NoError(t, err)
		encoded, err := marshalSigningKey(key, "")
		require.NoError(t, err)
		password := ""
		if input.ID == "identity-ca" {
			password = "test identity"
		}
		points := make([]string, 0, len(bases))
		for _, entry := range bases {
			points = append(points, pkihttp.CRLURL(entry, pkihttp.Fingerprint(cert.Raw)))
		}
		w.call("POST", "issuers", authorityInput{ID: input.ID, Parent: input.Parent, IdentityCA: input.IdentityCA, DistributionPoints: points, Certificate: string(certificatePEM(cert.Raw)), Key: string(encoded), Password: password, FirstCRL: true}, 201)
		parent = pki.Issuer{CRLURLs: points, Signer: key, Chain: append([]*x509.Certificate{cert}, parent.Chain...)}
		ca = append(ca, parent)
	}
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	peer, err := pki.NewPeerID(key.Public())
	require.NoError(t, err)
	start, end := now.Add(-2*time.Hour), now.Add(time.Minute)
	identity, err := ca[2].IssueNode(csr, peer, start, end)
	require.NoError(t, err)
	// External issuers can encode the same common name as a UTF8String.
	rdn := identity.Subject.ToRDNSequence()
	rdn[0][0].Value = asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(identity.Subject.CommonName)}
	identity.RawSubject, err = asn1.Marshal(rdn)
	require.NoError(t, err)
	identityDER, err := x509.CreateCertificate(rand.Reader, identity, ca[2].Chain[0], key.Public(), ca[2].Signer)
	require.NoError(t, err)
	identity, err = x509.ParseCertificate(identityDER)
	require.NoError(t, err)
	grant, err := ca[1].IssueGrant(csr, pki.Enrollment{Name: "edge", PublicKeyHash: peer, IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1"), Scope: pki.Scope{Network: "lab"}, NotBefore: start, NotAfter: end})
	require.NoError(t, err)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "wrong-issuer", IdentityIssuer: "root", NodePEM: string(certificatePEM(identity.Raw)), GrantPEM: string(certificatePEM(grant.Raw))}, 400)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "edge", IdentityIssuer: "identity-ca", NodePEM: string(certificatePEM(identity.Raw)), GrantPEM: string(certificatePEM(grant.Raw))}, 200)
	client := front.Client()
	send := func(path string, body any) (int, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		require.NoError(t, err)
		resp, err := client.Post(base+path, "application/json", bytes.NewReader(data))
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, data
	}
	proof := func(role string, domain, node, target []byte) pkihttp.Request {
		t.Helper()
		code, data := send("/v1/challenge", nil)
		require.Equal(t, 200, code)
		var token string
		require.NoError(t, json.Unmarshal(data, &token))
		binding := pkihttp.Binding{Role: role, Authority: pkihttp.Digest(domain), Challenge: token, Node: pkihttp.Digest(node), Target: pkihttp.Digest(target)}
		signed, err := binding.Sign(key)
		require.NoError(t, err)
		return pkihttp.Request{Node: node, CSR: signed}
	}
	root := ca[0].Chain[0].Raw
	code, _ := send("/v1/renew/identity", proof("identity", root, identity.Raw, identity.Raw))
	require.Equal(t, 403, code)
	memberPath := "members/" + peer.String()
	horizon := now.Add(time.Hour)
	w.call("PUT", "workspace/service", map[string]any{"URLs": bases}, 204)
	permission := renewalPermission{Enabled: true, Until: &horizon}
	w.call("PUT", memberPath+"/renewal/identity", permission, 204)
	w.call("PUT", memberPath+"/renewal/grant?cluster=cluster", permission, 204)
	code, _ = send("/v1/renew/identity", proof("identity", ca[1].Chain[0].Raw, identity.Raw, identity.Raw))
	require.Equal(t, 403, code)
	req := proof("identity", root, identity.Raw, identity.Raw)
	w.unlocked.Delete("identity-ca")
	code, _ = send("/v1/renew/identity", req)
	require.Equal(t, 503, code)
	require.NoError(t, w.Unlock("identity-ca", "test identity"))
	code, _ = send("/v1/renew/identity", req)
	require.Equal(t, 403, code)
	tampered := proof("identity", root, identity.Raw, identity.Raw)
	tampered.CSR[len(tampered.CSR)-1] ^= 1
	code, _ = send("/v1/renew/identity", tampered)
	require.Equal(t, 403, code)
	retirement := decision{target: target{Kind: "identity", ID: peer.String()}}
	retirement.Token = w.decision(retirement, 200).Token
	files := unzip(t, w.call("GET", memberPath+"/bundle?cluster=cluster", nil, 200))
	files["pki/node.key"], err = marshalSigningKey(key, "")
	require.NoError(t, err)
	files["initial.pem"] = files["pki/node.pem"]
	files["https.pem"] = certificatePEM(front.Certificate().Raw)
	files["node.yml"] = append(files["node.yml"], []byte("transport:\n  listen:\n    udp:\n      - 127.0.0.1:0\n")...)
	dir := t.TempDir()
	for name, b := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, b, 0o600))
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for run := range 2 {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChaosRenewalThroughProxy$")
		cmd.Env = append(os.Environ(), "GODEBUG=x509usefallbackroots=1", "WAYSPLICE_TEST_RENEWAL_DEPLOYMENT="+filepath.Join(dir, "node.yml"))
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		if run == 0 {
			for _, file := range []string{"pki/node.pem", "pki/grant.pem"} {
				data, err := os.ReadFile(filepath.Join(dir, file))
				require.NoError(t, err)
				certs, err := pki.ParseCertificatesPEM(data)
				require.NoError(t, err)
				require.True(t, certs[0].NotAfter.Equal(horizon), file)
				if file == "pki/node.pem" {
					require.Len(t, certs, 2)
					require.Equal(t, ca[2].Chain[0].Raw, certs[1].Raw)
				}
			}
		}
	}
	require.True(t, dropped.Load())
	m := w.view().Members[0]
	require.True(t, m.Identity.Expires.Equal(horizon))
	require.True(t, m.Memberships[0].Grant.Expires.Equal(horizon))
	versions := w.details(peer.String())
	require.Len(t, versions.Identities, 2)
	require.Len(t, versions.Grants, 2)
	// The identity issuer may already have renewed this same key.
	other, err := ca[2].IssueNode(csr, peer, now, now.Add(24*time.Hour))
	require.NoError(t, err)
	code, pemGrant := send("/v1/renew/grant", proof("grant", ca[1].Chain[0].Raw, other.Raw, grant.Raw))
	require.Equal(t, 200, code)
	grantChain, err := pki.ParseCertificatesPEM(pemGrant)
	require.NoError(t, err)
	require.Equal(t, m.Memberships[0].Grant.Serial, grantChain[0].SerialNumber.String())
	// Retirement was previewed before the two writes. Both successors must enter the reviewed CRLs.
	latest := w.decision(retirement, 409)
	require.Len(t, latest.Versions["identity-ca"], 2)
	require.Len(t, latest.Versions["cluster"], 2)
	retirement.Token = latest.Token
	require.True(t, w.decision(retirement, 200).Completed)
	code, _ = send("/v1/renew/identity", proof("identity", root, identity.Raw, identity.Raw))
	require.Equal(t, 403, code)
	for id, cert := range map[string]*x509.Certificate{"identity-ca": identity, "cluster": grant} {
		issuer := ca[2].Chain[0]
		if id == "cluster" {
			issuer = ca[1].Chain[0]
		}
		path := pkihttp.CRLURL(base, pkihttp.Fingerprint(issuer.Raw))
		resp, err := client.Get(path)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		crl, err := pki.ParseFullCRL(data, issuer)
		require.NoError(t, err)
		require.Len(t, crl.RevokedCertificateEntries, 2)
		require.Contains(t, revocationTimes(crl), cert.SerialNumber.String())
	}
}

func TestPublishedCRLRefreshOnUnlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := testWorkspace(t)
		w.call("POST", "issuers", authorityInput{ID: "root", Password: "root pass"}, 201)
		require.NoError(t, w.db.Update(func(tx *bolt.Tx) error {
			s := w.issuers(tx)
			ca, err := s.get("root")
			if err != nil {
				return err
			}
			signer, err := s.signer("root")
			if err != nil {
				return err
			}
			now := time.Now()
			ca.CRL, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number: big.NewInt(12), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(45), RevocationTime: now.Add(-time.Hour)}},
			}, ca.cert, signer)
			if err != nil {
				return err
			}
			return put(tx, authorities, "root", ca.authority)
		}))
		w.unlocked.Delete("root")
		handler := w.CertificateHandler()
		path := "/v1/crls/" + w.view().Issuers[0].Fingerprint
		readList := func() *x509.RevocationList {
			synctest.Wait()
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
			require.Equal(t, http.StatusOK, res.Code)
			list, err := x509.ParseRevocationList(res.Body.Bytes())
			require.NoError(t, err)
			return list
		}
		require.Equal(t, int64(12), readList().Number.Int64())
		w.call("POST", "issuers/root/unlock", map[string]string{"Password": "root pass"}, 204)
		list := readList()
		require.Equal(t, int64(13), list.Number.Int64())
		require.True(t, list.NextUpdate.After(time.Now().Add(7*24*time.Hour)))
		require.Len(t, list.RevokedCertificateEntries, 1)
		require.Equal(t, int64(45), list.RevokedCertificateEntries[0].SerialNumber.Int64())
	})
}
