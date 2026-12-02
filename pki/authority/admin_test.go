package authority

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	"go.yaml.in/yaml/v3"
)

var testToken = [32]byte{1}

func panelRequest(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://localhost/api/"+path, strings.NewReader(body))
	r.Header.Set("Authorization", fmt.Sprintf("Bearer %x", testToken))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type workspaceTest struct {
	*testing.T
	*Workspace
	api http.Handler
}

func testWorkspace(t *testing.T) workspaceTest {
	t.Helper()
	db, e := Open(filepath.Join(t.TempDir(), "signer"))
	require.NoError(t, e)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	w := workspaceTest{t, db, db.ManagementHandler(testToken, "")}
	w.call("PUT", "workspace/service", map[string]any{"AllowUnknownRevocation": true}, 204)
	return w
}

func (w workspaceTest) call(method, path string, input any, status int) []byte {
	w.Helper()
	body, e := json.Marshal(input)
	require.NoError(w.T, e)
	return w.request(method, path, string(body), status)
}

func (w workspaceTest) request(method, path, body string, status int) []byte {
	w.Helper()
	r := panelRequest(w.api, method, path, body)
	if r.Code != status {
		var detail string
		if r.Code >= 400 {
			detail = r.Body.String()
		}
		w.Fatalf("%s %s: got HTTP %d, want %d. %s", method, path, r.Code, status, detail)
	}
	return r.Body.Bytes()
}

func (w workspaceTest) view() inventory {
	w.Helper()
	var v inventory
	require.NoError(w.T, json.Unmarshal(w.call("GET", "workspace", nil, 200), &v))
	return v
}

func (w workspaceTest) details(peer string) memberDetails {
	w.Helper()
	var details memberDetails
	require.NoError(w.T, json.Unmarshal(w.call("GET", "members/"+peer+"?cluster=cluster", nil, 200), &details))
	return details
}

func (w workspaceTest) decision(d decision, status int) withdrawal {
	w.Helper()
	var result withdrawal
	require.NoError(w.T, json.Unmarshal(w.call("POST", "decisions", d, status), &result))
	return result
}

func (w workspaceTest) seed() {
	w.Helper()
	w.call("POST", "issuers", authorityInput{ID: "root"}, 201)
	w.call("POST", "issuers", authorityInput{ID: "cluster", Parent: "root", Network: "lab", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}, Routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Pools: []netip.Prefix{netip.MustParsePrefix("10.13.0.192/27")}}, 201)
}

func TestIdentityCADelegation(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	end := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	w.call("POST", "issuers", authorityInput{ID: "devices", Parent: "root", IdentityCA: true, MaxPathLen: 1, NotAfter: &end}, 201)
	child := authorityInput{ID: "region", Parent: "devices", IdentityCA: true, MaxPathLen: 1}
	w.call("POST", "issuers", child, 400)
	child.MaxPathLen = 0
	w.call("POST", "issuers", child, 201)
	certs, err := pki.ParseCertificatesPEM(w.call("GET", "issuers/region/ca.pem", nil, 200))
	require.NoError(t, err)
	require.True(t, certs[0].MaxPathLenZero)
	w.call("POST", "issuers", authorityInput{ID: "lower", Parent: "region", IdentityCA: true}, 400)

	// An external CA can outlive its parent and omit its own path length.
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	template := *certs[0]
	template.Subject = pkix.Name{CommonName: "imported"}
	template.RawSubject, template.SubjectKeyId = nil, nil
	template.SerialNumber = nil
	template.NotAfter = end.Add(24 * time.Hour)
	template.MaxPathLen, template.MaxPathLenZero = -1, false
	var der, missingUsage []byte
	require.NoError(t, w.db.View(func(tx *bolt.Tx) error {
		store := w.issuers(tx)
		parent, err := store.get("devices")
		if err != nil {
			return err
		}
		signer, err := store.signer("devices")
		if err != nil {
			return err
		}
		der, err = x509.CreateCertificate(rand.Reader, &template, parent.cert, key.Public(), signer)
		if err != nil {
			return err
		}
		template.ExtKeyUsage = nil
		missingUsage, err = x509.CreateCertificate(rand.Reader, &template, parent.cert, key.Public(), signer)
		return err
	}))
	encoded, err := marshalSigningKey(key, "")
	require.NoError(t, err)
	w.call("POST", "issuers", authorityInput{ID: "missing-usage", Parent: "devices", IdentityCA: true, Certificate: string(certificatePEM(missingUsage)), Key: string(encoded), FirstCRL: true}, 400)
	w.call("POST", "issuers", authorityInput{ID: "imported", Parent: "devices", IdentityCA: true, Certificate: string(certificatePEM(der)), Key: string(encoded), FirstCRL: true}, 201)
	view := w.view()
	index := slices.IndexFunc(view.Issuers, func(i issuerView) bool { return i.ID == "imported" })
	require.GreaterOrEqual(t, index, 0)
	require.Equal(t, &signingLimits{Expires: end, RemainingCADepth: 0}, view.Issuers[index].Limits)
	require.Equal(t, []string{"clientAuth", "serverAuth"}, view.Issuers[index].ExtendedKeyUsage)
	in := memberInput{Name: "edge", IdentityIssuer: "imported", Generate: true, NotAfter: &template.NotAfter}
	w.call("POST", "members?cluster=cluster", in, 400)
	in.NotAfter = &end
	w.call("POST", "members?cluster=cluster", in, 200)
}

func TestImportedSiteCAInheritance(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{CommonName: "Imported site"})
	require.NoError(t, err)
	var site *x509.Certificate
	require.NoError(t, w.db.View(func(tx *bolt.Tx) error {
		store := w.issuers(tx)
		issuer, err := store.path("cluster", nil)
		if err != nil {
			return err
		}
		issuer.Signer, err = store.signer("cluster")
		if err != nil {
			return err
		}
		profile := pki.CAProfile{
			Subject: csr.Subject, NotBefore: issuer.Chain[0].NotBefore, NotAfter: issuer.Chain[0].NotAfter, MaxPathLen: 1,
			PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")},
		}
		site, err = issuer.IssueCA(csr, profile, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
		return err
	}))
	_, scoped, err := pki.CertificateScope(site)
	require.NoError(t, err)
	require.False(t, scoped)
	encoded, err := marshalSigningKey(key, "")
	require.NoError(t, err)
	w.call("POST", "issuers", authorityInput{ID: "imported-site", Parent: "cluster", Certificate: string(certificatePEM(site.Raw)), Key: string(encoded), FirstCRL: true}, 201)
	v := w.view()
	index := slices.IndexFunc(v.Issuers, func(i issuerView) bool { return i.ID == "imported-site" })
	require.GreaterOrEqual(t, index, 0)
	require.Equal(t, "site", v.Issuers[index].Role)
	require.Equal(t, "lab", v.Issuers[index].Network)
	require.Equal(t, []string{"codeSigning"}, v.Issuers[index].ExtendedKeyUsage)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, v.Issuers[index].Routes)
	w.call("POST", "issuers", authorityInput{ID: "child", Parent: "imported-site", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/26"), netip.MustParsePrefix("fd13::/66")}}, 201)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "edge", Issuer: "child", Generate: true, Routes: v.Issuers[index].Routes}, 200)
}

func TestRevokedSerialPages(t *testing.T) {
	w := testWorkspace(t)
	w.call("POST", "issuers", authorityInput{ID: "root"}, 201)
	serials := make([]string, 105)
	for i := range serials {
		serials[i] = fmt.Sprint(i + 1)
	}
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error {
		_, err := w.issuers(tx).publishCRL("root", nil, serials...)
		return err
	}))
	require.Equal(t, len(serials), w.view().Issuers[0].CRLEntries)
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"", serials[:100]},
		{"?page=2", serials[100:]},
		{"?serial=104", []string{"104"}},
		{"?serial=106", []string{}},
	} {
		var result revokedSerialsPage
		require.NoError(t, json.Unmarshal(w.request("GET", "issuers/root/revoked"+tc.query, "", 200), &result))
		require.Equal(t, 2, result.Pages)
		require.Equal(t, tc.want, result.Serials, tc.query)
	}
}

func unzip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	files := map[string][]byte{}
	for _, f := range archive.File {
		r, err := f.Open()
		require.NoError(t, err)
		files[f.Name], err = io.ReadAll(r)
		require.NoError(t, err)
		require.NoError(t, r.Close())
		require.Equal(t, os.FileMode(0o600), f.Mode().Perm())
	}
	return files
}

func TestSignedDeploymentLifecycle(t *testing.T) {
	w := testWorkspace(t)
	db := w.db
	dir := t.TempDir()
	socket := filepath.Join(dir, "run", "n.sock")
	distribution := testutil.HTTPS(t, http.StripPrefix("/pki", w.CertificateHandler()))
	serviceURLs := distribution.URL + "/pki"
	w.call("PUT", "workspace/service", map[string]any{"URLs": []string{serviceURLs}}, 204)
	for _, body := range []string{`{"ID":"root"}`, `{"ID":"cluster","Parent":"root","Network":"lab","Prefixes":["10.13.0.0/24","fd13::/64"],"Routes":["192.0.2.0/24"]}`, `{"ID":"site","Parent":"cluster","Prefixes":["10.13.0.32/28","fd13::20/124"]}`} {
		w.request("POST", "issuers", body, 201)
	}
	w.request("POST", "members?cluster=cluster", `{"Generate":true,"Name":"edge","Settings":{"Interface":{"Mode":"tun","Name":"wrong/name"}}}`, 400)
	policy := &renewalPermission{Enabled: true}
	in := memberInput{Name: "edge", Issuer: "site", Generate: true, IdentityRenewal: policy, GrantRenewal: policy}
	in.Settings.Interface.MTU = 1400
	in.Settings.BytesPerSecond = 300000
	in.Settings.Broadcast = true
	in.Settings.Multicast.Enabled = true
	in.Settings.Multicast.Groups = []netip.Addr{netip.MustParseAddr("ff05::80")}
	in.Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	in.Settings.Routes.Advertise = []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}
	in.Settings.Routes.Accept = waysplice.ImportedRoutes{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Via: netip.MustParseAddr("10.13.0.17")}}
	in.Settings.Forwards.MeshToHost = []deploycfg.Forward{{Protocol: "tcp", Listen: ":8443", Target: "127.0.0.1:443"}}
	in.Settings.Forwards.HostToMesh = []deploycfg.Forward{{Protocol: "udp", Listen: "127.0.0.1:0", Target: "[fd13::1]:53"}}
	files := unzip(t, w.call("POST", "members?cluster=cluster", in, 200))
	var cfg deploycfg.File
	require.NoError(t, yaml.Unmarshal(files["node.yml"], &cfg))
	require.Equal(t, in.Settings, cfg.Deployment)
	require.Equal(t, map[string][]string{"grant": {serviceURLs}, "identity": {serviceURLs}}, cfg.PKI.Renew)
	require.ElementsMatch(t, []string{"node.yml", "pki/node.pem", "pki/node.key", "pki/grant.pem", "pki/root.pem"}, slices.Collect(maps.Keys(files)))
	for name, data := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	path := filepath.Join(dir, "node.yml")
	const listen = "transport:\n  listen:\n    udp:\n      - 127.0.0.1:0\n"
	require.NoError(t, os.WriteFile(path, append(files["node.yml"], listen...), 0o600))
	require.NoError(t, service.Check(t.Context(), path, service.Options{}))
	var view inventory
	require.NoError(t, json.Unmarshal(w.request("GET", "workspace", "", 200), &view))
	require.Len(t, view.Members, 1)
	m := view.Members[0]
	require.Equal(t, in.Settings.Routes.Advertise, m.Memberships[0].AdvertisedRoutes)
	require.Equal(t, "10.13.0.32", m.Memberships[0].Addresses.IPv4.String())
	require.Equal(t, "fd13::20", m.Memberships[0].Addresses.IPv6.String())
	site, err := pki.ParseCertificatesPEM(files["pki/grant.pem"])
	require.NoError(t, err)
	for _, leaf := range []struct{ issuer, serial string }{
		{"root", m.Identity.Serial}, {"site", m.Memberships[0].Grant.Serial}, {"cluster", site[1].SerialNumber.String()},
	} {
		t.Run("revoked by "+leaf.issuer, func(t *testing.T) {
			tx, err := db.Begin(true)
			require.NoError(t, err)
			defer func() { require.NoError(t, tx.Rollback()) }()
			_, err = (&issuerStore{tx: tx}).publishCRL(leaf.issuer, nil, leaf.serial)
			require.NoError(t, err)
			var current inventory
			require.NoError(t, current.load(w.issuers(tx)))
			require.Empty(t, current.Members[0].Memberships[0].AdvertisedRoutes)
			_, err = (&issuerStore{tx: tx}).enroll(memberInput{}, m.Peer, "cluster", "grant")
			require.ErrorContains(t, err, "issuer "+leaf.issuer+" revoked serial "+leaf.serial)
		})
	}
	w.request("POST", "members/"+m.Peer+"/grant?cluster=cluster", `{"IPv4":"10.13.0.33","IPv6":"fd13::21"}`, 204)
	renewed := unzip(t, w.request("GET", "members/"+m.Peer+"/bundle?cluster=cluster", "", 200))
	require.NotContains(t, renewed, "pki/node.key")
	chain, err := pki.ParseCertificatesPEM(renewed["pki/grant.pem"])
	require.NoError(t, err)
	identity, err := pki.ReadIdentity(chain[0])
	require.NoError(t, err)
	require.Equal(t, m.Memberships[0].Addresses, identity.Addresses)
	require.Equal(t, m.Peer, identity.ID.String())
	if runtime.GOOS != "linux" {
		return
	}

	ctx := t.Context()
	require.NoError(t, os.WriteFile(path, append(renewed["node.yml"], listen...), 0o600))
	svc, err := service.Start(ctx, path, service.Options{SocketPath: socket})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	client := localapi.Client{SocketPath: socket}
	_, err = client.SetRelayDraining(ctx, true)
	require.NoError(t, err)
	live, err := client.Status(ctx, netip.Addr{})
	require.NoError(t, err)
	direct, err := svc.Status(ctx, netip.Addr{})
	require.NoError(t, err)
	require.Equal(t, live.Node.Peer, direct.Node.Peer)
	require.Len(t, live.Forwards, 3)
	require.Equal(t, live.Forwards, direct.Forwards)
	direct.Forwards[0] = localapi.ForwardStatus{}
	again, err := svc.Status(ctx, netip.Addr{})
	require.NoError(t, err)
	require.Equal(t, live.Forwards, again.Forwards)
	require.Eventually(t, func() bool { live, err = client.Status(ctx, netip.Addr{}); return err == nil && live.Node.Ready }, 5*time.Second, 10*time.Millisecond)
	require.True(t, live.Relay.Draining)
	require.Len(t, live.CRLs, 3)
	paths, err := client.Paths(ctx)
	require.NoError(t, err)
	require.Empty(t, paths)
	// A partial deployment keeps the active pair, then a complete retry installs both leaves.
	grantFile := filepath.Join(dir, "pki", "grant.pem")
	require.NoError(t, os.WriteFile(grantFile, []byte("incomplete"), 0o600))
	partial, err := client.Reload(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, partial.Failed)
	require.NoError(t, os.WriteFile(grantFile, renewed["pki/grant.pem"], 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pki/node.pem"), renewed["pki/node.pem"], 0o600))
	report, err := client.Reload(ctx)
	require.NoError(t, err)
	require.Contains(t, report.Applied, "credentials")
	live, err = client.Status(ctx, netip.Addr{})
	require.NoError(t, err)
	require.True(t, live.Node.Ready)
	require.Equal(t, m.Peer, live.Node.Peer.String())
	require.Equal(t, m.Identity.Serial, live.Node.NodeSerial)
	require.NotEqual(t, m.Memberships[0].Grant.Serial, live.Node.GrantSerial)
	require.Eventually(t, func() bool {
		status, err := client.Status(ctx, netip.Addr{})
		require.NoError(t, err)
		return !slices.ContainsFunc(status.CRLs, func(src waysplice.CRLStatus) bool { return src.Pending })
	}, 5*time.Second, 10*time.Millisecond)
	w.request("POST", "issuers/site/crl", `{"Serial":"`+live.Node.GrantSerial+`"}`, 204)
	_, err = client.Reload(ctx)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		current, err := client.Status(ctx, netip.Addr{})
		require.NoError(t, err)
		return !current.Node.Ready
	}, 5*time.Second, 10*time.Millisecond)
}

func TestWorkspaceAllocationAndTakeover(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workspace")
	db, err := Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() {
		if db != nil {
			require.NoError(t, db.Close())
		}
	})
	_, err = Open(dir)
	require.Error(t, err)
	h := db.ManagementHandler(testToken, "")
	const originalURL = "https://one.example/issuer"
	const nextURL = "https://two.example/issuer"
	require.Equal(t, 204, panelRequest(h, "PUT", "workspace/service", `{"URLs":["`+originalURL+`"]}`).Code)
	require.Equal(t, 201, panelRequest(h, "POST", "issuers", `{"ID":"root","Password":"takeover-root"}`).Code)
	require.Equal(t, 201, panelRequest(h, "POST", "issuers", `{"ID":"cluster","Parent":"root","Network":"test","Prefixes":["10.0.0.0/28","fd00::/124"]}`).Code)
	const count = 8
	var wg sync.WaitGroup
	issued := make(chan *httptest.ResponseRecorder, count)
	updated := make(chan int, 1)
	wg.Go(func() { updated <- panelRequest(h, "PUT", "workspace/service", `{"URLs":["`+nextURL+`"]}`).Code })
	for range count {
		wg.Go(func() {
			issued <- panelRequest(h, "POST", "members?cluster=cluster", `{"Generate":true,"Name":"worker","IdentityRenewal":{"Enabled":true},"GrantRenewal":{"Enabled":true}}`)
		})
	}
	wg.Wait()
	close(issued)
	require.Equal(t, 204, <-updated)
	for response := range issued {
		require.Equal(t, 200, response.Code)
		var config deploycfg.File
		require.NoError(t, yaml.Unmarshal(unzip(t, response.Body.Bytes())["node.yml"], &config))
		require.Contains(t, [][]string{{originalURL}, {nextURL}}, config.PKI.Renew["identity"])
		require.Equal(t, config.PKI.Renew["grant"], config.PKI.Renew["identity"])
	}

	var first inventory
	require.NoError(t, json.Unmarshal(panelRequest(h, "GET", "workspace", "").Body.Bytes(), &first))
	require.Len(t, first.Members, count)
	claimed := make(map[netip.Addr]bool)
	for _, m := range first.Members {
		require.False(t, claimed[m.Memberships[0].Addresses.IPv4])
		require.False(t, claimed[m.Memberships[0].Addresses.IPv6])
		claimed[m.Memberships[0].Addresses.IPv4] = true
		claimed[m.Memberships[0].Addresses.IPv6] = true
	}
	m := first.Members[0]
	require.Equal(t, 204, panelRequest(h, "POST", "issuers/cluster/crl", `{"Serial":"`+m.Memberships[0].Grant.Serial+`"}`).Code)
	require.NoError(t, db.Close())
	db, err = Open(dir)
	require.NoError(t, err)
	source := workspaceTest{t, db, db.ManagementHandler(testToken, "")}
	reopened := source.view()
	require.Len(t, reopened.Members, count)
	require.Equal(t, m.Peer, reopened.Members[0].Peer)
	require.Equal(t, m.Memberships[0].Addresses, reopened.Members[0].Memberships[0].Addresses)
	require.Equal(t, "revoked", reopened.Members[0].Memberships[0].Grant.State)
	takeover := testWorkspace(t)
	for _, id := range []string{"root", "cluster"} {
		var in authorityInput
		require.NoError(t, db.db.View(func(tx *bolt.Tx) error {
			a, err := read[authority](tx, authorities, id)
			if err != nil {
				return err
			}
			in = authorityInput{
				ID: id, Parent: a.Parent, Certificate: string(certificatePEM(a.Cert)),
				Key: string(tx.Bucket([]byte(signers)).Get([]byte(id))),
				CRL: string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: a.CRL})),
			}
			return nil
		}))
		if id == "root" {
			require.Contains(t, in.Key, "BEGIN ENCRYPTED PRIVATE KEY")
			in.Password = "incorrect"
			takeover.call("POST", "issuers", in, 400)
			in.Password = "takeover-root"
		} else {
			in.Password = "protect imported key"
		}
		takeover.call("POST", "issuers", in, 201)
		require.NoError(t, takeover.db.View(func(tx *bolt.Tx) error {
			stored := tx.Bucket([]byte(signers)).Get([]byte(id))
			if id == "root" {
				require.Equal(t, in.Key, string(stored))
			} else {
				block, _ := pem.Decode(stored)
				require.NotNil(t, block)
				require.Equal(t, encryptedKeyLabel, block.Type)
			}
			return nil
		}))
	}
	importMember := func(m memberSummary, status int) []byte {
		t.Helper()
		files := unzip(t, source.call("GET", "members/"+m.Peer+"/bundle?cluster=cluster", nil, 200))
		return takeover.call("POST", "members?cluster=cluster", memberInput{Name: m.Identity.Name, NodePEM: string(files["pki/node.pem"]), GrantPEM: string(files["pki/grant.pem"])}, status)
	}
	importMember(first.Members[1], 200)
	signer, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(signer, pkix.Name{CommonName: "csr-member"})
	require.NoError(t, err)
	peer, err := pki.NewPeerID(signer.Public())
	require.NoError(t, err)
	in := memberInput{Name: "csr-member", CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), Fingerprint: peer.String(), IPv4: first.Members[1].Memberships[0].Addresses.IPv4}
	require.Contains(t, string(takeover.call("POST", "members?cluster=cluster", in, 400)), "unavailable member address")
	// The other workspace has independently issued a grant with this IPv6 address.
	other := first.Members[2]
	in.IPv4, in.IPv6 = netip.MustParseAddr("10.0.0.12"), other.Memberships[0].Addresses.IPv6
	files := unzip(t, takeover.call("POST", "members?cluster=cluster", in, 200))
	require.NotContains(t, files, "pki/node.key")
	require.Contains(t, string(importMember(other, 400)), "unavailable member address "+in.IPv6.String())
	// The failed import must leave its IPv4 address available.
	takeover.call("POST", "members?cluster=cluster", memberInput{Name: "next", Generate: true, IPv4: other.Memberships[0].Addresses.IPv4}, 200)
	takeover.call("POST", "issuers/cluster/crl", map[string]string{"Serial": "123"}, 204)
	list, err := x509.ParseRevocationList(takeover.call("GET", "issuers/cluster/list.crl", nil, 200))
	require.NoError(t, err)
	require.Equal(t, "3", list.Number.String())
	require.Len(t, list.RevokedCertificateEntries, 2)
	require.Equal(t, m.Memberships[0].Grant.Serial, list.RevokedCertificateEntries[0].SerialNumber.String())
}

func TestPanelAPIBehindProxy(t *testing.T) {
	h := testWorkspace(t).api
	for _, tc := range []struct {
		host, origin, site string
		status             int
	}{
		{"panel.example", "https://panel.example", "same-origin", http.StatusOK},
		{"127.0.0.1:8380", "https://panel.example", "same-origin", http.StatusOK},
		{"panel.example", "https://another.example", "cross-site", http.StatusForbidden},
	} {
		r := httptest.NewRequest("GET", "http://"+tc.host+"/api/workspace", nil)
		r.Header.Set("Authorization", fmt.Sprintf("Bearer %x", testToken))
		r.Header.Set("Sec-Fetch-Site", tc.site)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, tc.status, w.Code)
	}
}

func TestDelegatedGrantValidityAndHistory(t *testing.T) {
	w := testWorkspace(t)
	now := time.Now().UTC().Truncate(time.Second)
	rootEnd, siteEnd := now.AddDate(1, 0, 0), now.AddDate(0, 2, 0)
	w.call("POST", "issuers", map[string]any{"ID": "root", "not_after": rootEnd}, 201)
	cluster := map[string]any{"ID": "cluster", "Parent": "root", "Network": "lab", "Prefixes": []string{"10.13.0.0/24", "fd13::/64"}, "not_after": rootEnd.Add(time.Hour)}
	w.call("POST", "issuers", cluster, 400)
	delete(cluster, "not_after")
	w.call("POST", "issuers", cluster, 201)
	w.call("POST", "issuers", map[string]any{"ID": "field", "Parent": "cluster", "Prefixes": []string{"10.13.0.16/28", "fd13::10/124"}, "not_after": siteEnd}, 201)
	end := now.AddDate(0, 1, 0)
	input := map[string]any{"Generate": true, "Name": "station", "Issuer": "field", "not_after": rootEnd}
	w.call("POST", "members?cluster=cluster", input, 400)
	input["not_after"] = end
	station := unzip(t, w.call("POST", "members?cluster=cluster", input, 200))
	certs, err := pki.ParseCertificatesPEM(station["pki/node.pem"])
	require.NoError(t, err)
	require.Equal(t, end, certs[0].NotAfter)
	peer, err := pki.NewPeerID(certs[0].PublicKey)
	require.NoError(t, err)
	w.call("POST", "members/"+peer.String()+"/grant?cluster=cluster", map[string]any{"not_after": siteEnd}, 204)
	renewed := unzip(t, w.call("GET", "members/"+peer.String()+"/bundle?cluster=cluster", nil, 200))
	chain, err := pki.ParseCertificatesPEM(renewed["pki/grant.pem"])
	require.NoError(t, err)
	require.Equal(t, siteEnd, chain[0].NotAfter)
	v := w.view()
	require.Len(t, v.Members, 1)
	detail := w.details(peer.String())
	require.Len(t, detail.Grants, 2)
	require.Equal(t, end, detail.Grants[0].Until)
	require.Equal(t, certs[0].SerialNumber.String(), detail.Identities[0].Serial)
	require.Equal(t, "10.13.0.16", v.Members[0].Memberships[0].Addresses.IPv4.String())
}

func TestCertificateServiceEntrypoints(t *testing.T) {
	w := testWorkspace(t)
	bases := []string{"http://10.13.0.10:8080", "https://pki.example/prefix"}
	w.call("PUT", "workspace/service", map[string]any{"URLs": append(slices.Clone(bases), bases[0])}, 204)
	w.call("POST", "issuers", authorityInput{ID: "root"}, 201)
	w.call("POST", "issuers", authorityInput{ID: "cluster", Parent: "root", Network: "lab", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}}, 201)
	require.Equal(t, bases, w.view().ServiceURLs)
	policy := &renewalPermission{Enabled: true}
	files := unzip(t, w.call("POST", "members?cluster=cluster", memberInput{Name: "worker", Generate: true, IdentityRenewal: policy, GrantRenewal: policy}, 200))
	var deployment deploycfg.File
	require.NoError(t, yaml.Unmarshal(files["node.yml"], &deployment))
	require.Equal(t, map[string][]string{"identity": bases, "grant": bases}, deployment.PKI.Renew)
	for _, path := range []string{"pki/node.pem", "pki/grant.pem"} {
		chain, err := pki.ParseCertificatesPEM(files[path])
		require.NoError(t, err)
		for _, cert := range chain {
			require.Len(t, cert.CRLDistributionPoints, 2)
			require.True(t, strings.HasPrefix(cert.CRLDistributionPoints[0], bases[0]+"/v1/crls/"))
			require.True(t, strings.HasPrefix(cert.CRLDistributionPoints[1], bases[1]+"/v1/crls/"))
		}
	}
	points := []string{"http://10.13.0.10:8080/device.crl", "https://pki.example/device.crl"}
	w.call("POST", "issuers", authorityInput{ID: "devices", Parent: "root", IdentityCA: true, DistributionPoints: append(slices.Clone(points), points[0])}, 201)
	view := w.view()
	index := slices.IndexFunc(view.Issuers, func(i issuerView) bool { return i.ID == "devices" })
	require.GreaterOrEqual(t, index, 0)
	require.Equal(t, points, view.Issuers[index].DistributionPoints)
}

func TestStrictDeploymentRequiresRecoveryEntrypoints(t *testing.T) {
	w := testWorkspace(t)
	w.call("PUT", "workspace/service", map[string]any{"URLs": []string{"http://10.13.0.10:8080"}}, 204)
	w.call("POST", "issuers", authorityInput{ID: "root"}, 201)
	w.call("POST", "issuers", authorityInput{ID: "cluster", Parent: "root", Network: "lab", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}}, 201)
	response := w.call("POST", "members?cluster=cluster", memberInput{Name: "worker", Generate: true}, 400)
	require.Contains(t, string(response), "missing HTTPS CRL distribution point")
	require.Empty(t, w.view().Members)
}
