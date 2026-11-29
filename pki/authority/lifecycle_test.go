package authority

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/pki"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	"go.yaml.in/yaml/v3"
)

func TestReviewedGrantChangeAndWithdrawal(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	allowed := netip.MustParsePrefix("192.0.2.0/24")
	enabled := netip.MustParsePrefix("192.0.2.0/25")
	w.call("POST", "issuers", authorityInput{ID: "site", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}, Routes: []netip.Prefix{allowed}}, 201)
	vip := netip.MustParseAddr("10.13.0.200")
	in := memberInput{Name: "edge", Generate: true, Routes: []netip.Prefix{allowed}, VIPs: []netip.Addr{vip}}
	in.Settings.AnycastIPs = in.VIPs
	in.Settings.Routes.Advertise = []netip.Prefix{enabled}
	files := unzip(t, w.call("POST", "members", in, 200))
	m := w.view().Members[0]
	path := "members/" + m.Peer
	settings := w.details(m.Peer).Settings
	settings.Interface.MTU = 1410
	dual := deploycfg.Forward{Protocol: "udp", Listen: ":53", Target: "127.0.0.1:5353"}
	primary := deploycfg.Forward{Protocol: "tcp", Listen: netip.AddrPortFrom(m.Addresses.IPv4, 53).String(), Target: dual.Target}
	service := deploycfg.Forward{Protocol: "udp", Listen: netip.AddrPortFrom(vip, 53).String(), Target: dual.Target}
	conflictingGateway := netip.MustParseAddr("10.13.0.42")
	settings.Routes.Accept = nebula.ImportedRoutes{{Prefix: allowed, Via: conflictingGateway}}
	settings.Forwards.MeshToHost = []deploycfg.Forward{dual, primary, service}
	settings.Forwards.HostToMesh = []deploycfg.Forward{{Protocol: "udp", Listen: "127.0.0.1:1053", Target: service.Listen}}
	settings.StaticPeers = []string{"udp://192.0.2.8:4242"}
	w.call("PUT", path+"/deployment", map[string]any{"Settings": settings}, 204)
	conflict := settings
	conflict.Forwards.MeshToHost = slices.Concat(settings.Forwards.MeshToHost, []deploycfg.Forward{{Protocol: "udp", Listen: primary.Listen, Target: dual.Target}})
	require.Contains(t, string(w.call("PUT", path+"/deployment", map[string]any{"Settings": conflict}, 400)), "duplicate")
	require.Equal(t, settings.Forwards, w.details(m.Peer).Settings.Forwards)
	saved := w.view().Members[0]
	require.Equal(t, m.Identity.Serial, saved.Identity.Serial)
	require.Equal(t, m.Grant.Serial, saved.Grant.Serial)
	settings.Routes.Advertise = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	w.call("PUT", path+"/deployment", map[string]any{"Settings": settings}, 400)
	require.Equal(t, []netip.Prefix{enabled}, w.details(m.Peer).Settings.Routes.Advertise)
	identity := files["pki/node.pem"]
	grant := files["pki/grant.pem"]
	w.call("POST", path+"/identity", memberInput{}, 204)
	files = unzip(t, w.call("GET", path+"/bundle", nil, 200))
	require.NotEqual(t, identity, files["pki/node.pem"])
	require.Equal(t, grant, files["pki/grant.pem"])
	w.call("POST", path+"/grant", memberInput{}, 204)
	files = unzip(t, w.call("GET", path+"/bundle", nil, 200))
	require.NotEqual(t, grant, files["pki/grant.pem"])
	require.Contains(t, string(files["node.yml"]), enabled.String())
	history := w.details(m.Peer)
	require.Len(t, history.Identities, 2)
	require.Len(t, history.Grants, 2)
	next := memberInput{Name: "edge", Issuer: "site", IPv4: conflictingGateway, IPv6: m.Addresses.IPv6, Routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}}
	change := decision{target: target{"grant", m.Peer}, Change: &next}
	require.Contains(t, string(w.call("POST", "decisions", change, 400)), "192.0.2.0/24")
	next.IPv4 = netip.MustParseAddr("10.13.0.41")
	preview := w.decision(change, 200)
	require.Equal(t, []netip.Prefix{enabled}, preview.RemovedRoutes)
	require.Equal(t, []deploycfg.Forward{primary, service}, preview.RemovedForwards)
	require.Len(t, preview.Versions["cluster"], 2)
	w.call("POST", path+"/grant", memberInput{}, 204)
	change.Token = preview.Token
	updated := w.decision(change, 409)
	require.Len(t, updated.Versions["cluster"], 3)
	change.Token = updated.Token
	result := w.decision(change, 200)
	require.True(t, result.Completed)
	require.Equal(t, result, w.decision(change, 200))
	current := w.view().Members[0]
	require.Equal(t, next.IPv4, current.Addresses.IPv4)
	after := w.details(m.Peer)
	require.Empty(t, after.Settings.Routes.Advertise)
	require.Empty(t, after.Settings.AnycastIPs)
	require.Equal(t, []deploycfg.Forward{dual}, after.Settings.Forwards.MeshToHost)
	require.Equal(t, settings.Forwards.HostToMesh, after.Settings.Forwards.HostToMesh)
	require.Empty(t, after.ExportIssue)
	in.IPv4 = m.Addresses.IPv4
	w.call("POST", "members", in, 400)
	// Inject a failure in the second local issuer after the first list was written.
	retire := decision{target: target{"identity", m.Peer}}
	retire.Token = w.decision(retire, 200).Token
	before := w.call("GET", "issuers/root/list.crl", nil, 200)
	err := w.db.Update(func(tx *bolt.Tx) error {
		require.NoError(t, tx.Bucket([]byte(signers)).Put([]byte("site"), []byte("broken signer")))
		_, err := (&issuerStore{tx: tx}).decide(retire)
		return err
	})
	require.Error(t, err)
	require.Equal(t, before, w.call("GET", "issuers/root/list.crl", nil, 200))
	require.False(t, w.view().Members[0].Identity.Archived)
	receipt := w.decision(retire, 200)
	require.True(t, receipt.Completed)
	w.call("POST", "issuers/root/crl", nil, 204)
	require.Equal(t, receipt, w.decision(retire, 200))
	current = w.view().Members[0]
	require.True(t, current.Grant.Archived)
	require.True(t, current.Identity.Archived)
	history = w.details(m.Peer)
	require.Equal(t, "2", receipt.Signed["root"])
	require.Equal(t, "3", current.Identity.RevokedCRL)
	for _, v := range history.Identities {
		require.Equal(t, current.Identity.RevokedCRL, v.CRL)
	}
	for _, v := range append(history.Identities, history.Grants...) {
		require.NotNil(t, v.RevokedAt)
		require.NotEmpty(t, v.CRL)
	}
	// Simulate passage of the reservation deadline without delaying the test.
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error {
		until, e := time.Parse(time.RFC3339Nano, string(tx.Bucket([]byte(holds)).Get(m.Addresses.IPv4.AsSlice())))
		require.NoError(t, e)
		require.Equal(t, history.Grants[2].Until, until)
		past, e := time.Now().Add(-time.Minute).MarshalText()
		if e != nil {
			return e
		}
		return tx.Bucket([]byte(holds)).Put(m.Addresses.IPv4.AsSlice(), past)
	}))
	w.call("POST", "members", in, 200)
}

func TestOfflineRootAndExternalWithdrawal(t *testing.T) {
	signing := testWorkspace(t)
	signing.seed()
	original := unzip(t, signing.call("POST", "members", memberInput{Name: "edge", Generate: true}, 200))
	existing := signing.view().Members[0]
	local := testWorkspace(t)
	var csrText string
	require.NoError(t, signing.db.View(func(tx *bolt.Tx) error {
		m, e := read[member](tx, members, existing.Peer)
		if e != nil {
			return e
		}
		csrText = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: m.CSR}))
		for _, id := range []string{"root", "cluster"} {
			a, e := read[authority](tx, authorities, id)
			if e != nil {
				return e
			}
			input := authorityInput{ID: id, Parent: a.Parent, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.Cert})), CRL: string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: a.CRL}))}
			if id == "cluster" {
				input.Key = string(tx.Bucket([]byte(signers)).Get([]byte(id)))
			} else {
				local.call("POST", "issuers", input, 400)
				input.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(a.Cert))
			}
			local.call("POST", "issuers", input, 201)
		}
		return nil
	}))
	// Both issuance paths pin the same root before accepting an external grant.
	local.call("POST", "members", memberInput{Name: "edge", IdentityOnly: true, NodePEM: string(original["pki/node.pem"])}, 204)
	require.Nil(t, local.view().Members[0].Grant)
	path := "members/" + existing.Peer
	local.call("POST", path+"/grant", memberInput{CSR: csrText, Fingerprint: existing.Peer}, 204)
	first := unzip(t, local.call("GET", path+"/bundle", nil, 200))
	local.call("POST", path+"/grant", memberInput{}, 204)
	second := unzip(t, local.call("GET", path+"/bundle", nil, 200))
	require.Equal(t, first["pki/node.pem"], second["pki/node.pem"])
	require.NotEqual(t, first["pki/grant.pem"], second["pki/grant.pem"])
	retire := decision{target: target{"identity", existing.Peer}}
	retire.Token = local.decision(retire, 200).Token
	pending := local.decision(retire, 200)
	require.False(t, pending.Completed)
	require.Len(t, pending.External["root"], 1)
	require.Equal(t, pending, local.decision(retire, 200))
	require.Len(t, local.view().Pending, 1)
	local.call("GET", path+"/bundle", nil, 400)
	local.call("POST", path+"/grant", memberInput{}, 400)
	baseline := signing.call("GET", "issuers/root/list.crl", nil, 200)
	publish := func(serial string) []byte {
		signing.call("POST", "issuers/root/crl", map[string]string{"Serial": serial}, 204)
		return signing.call("GET", "issuers/root/list.crl", nil, 200)
	}
	install := func(b []byte, status int) {
		local.call("POST", "issuers/root/crl", map[string]string{"CRL": string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: b}))}, status)
	}
	install(publish("12345"), 204)
	require.Len(t, local.view().Pending, 1)
	install(baseline, 400)
	final := publish(existing.Identity.Serial)
	// Change the source while a download is in flight, then complete the withdrawal
	// through the configured online worker at the replacement URL.
	started, release := make(chan struct{}), make(chan struct{})
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
			_, _ = w.Write(final)
		case <-r.Context().Done():
		}
	}))
	defer old.Close()
	current := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(final) }))
	defer current.Close()
	source := func(url string) {
		local.call("PUT", "issuers/root/source", map[string]any{"URL": url, "SyncCRL": true}, 204)
	}
	source(old.URL)
	done := make(chan struct{})
	go func() { defer close(done); local.refreshCRLs(old.Client()) }()
	<-started
	source(current.URL)
	close(release)
	<-done
	require.Len(t, local.view().Pending, 1)
	local.RenewalHandler()
	require.Eventually(t, func() bool { return len(local.view().Pending) == 0 }, 3*time.Second, 5*time.Millisecond)
	install(final, 204)
	view := local.view()
	require.Empty(t, view.Pending)
	require.True(t, view.Members[0].Grant.Archived)
	require.True(t, view.Members[0].Identity.Archived)
	require.True(t, local.decision(retire, 200).Completed)
}

func TestResumeArchivedWorkspaceIssuers(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster-revoked=%t", revoked), func(t *testing.T) {
			w := testWorkspace(t)
			w.seed()
			affected := []target{{"ca", "root"}, {"ca", "cluster"}}
			for _, site := range []string{"east", "west"} {
				w.call("POST", "issuers", authorityInput{ID: site, Parent: "cluster", Prefixes: []netip.Prefix{
					netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65"),
				}}, 201)
				affected = append(affected, target{"ca", site})
			}
			west := decision{target: target{"ca", "west"}}
			west.Token = w.decision(west, 200).Token
			w.decision(west, 200)
			w.call("POST", "members", memberInput{Name: "former", Generate: true}, 200)
			peer := w.view().Members[0].Peer
			if revoked {
				for _, ca := range w.view().Issuers {
					if ca.ID == "cluster" {
						w.call("POST", "issuers/root/crl", map[string]string{"Serial": ca.Serial}, 204)
					}
				}
			}
			crl := w.call("GET", "issuers/root/list.crl", nil, 200)
			// Recreate the local records and receipt left by a workspace-wide archive.
			legacy := withdrawal{
				Target: target{"ca", "root"}, Token: "legacy",
				Affected: append(affected, target{"identity", peer}, target{"grant", peer}),
			}
			require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return applyWithdrawal(tx, &legacy) }))
			key, err := pki.GenerateKey("ed25519")
			require.NoError(t, err)
			csr, err := pki.CreateCSR(key, pkix.Name{CommonName: "new"})
			require.NoError(t, err)
			identity := memberInput{Name: "new", IdentityOnly: true, CSR: string(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE REQUEST", Bytes: csr.Raw,
			})), Fingerprint: fmt.Sprintf("%x", sha256.Sum256(csr.RawSubjectPublicKeyInfo))}
			require.Contains(t, string(w.call("POST", "members", identity, 400)), "issuer root is inactive")
			w.call("POST", "workspace/resume-issuance", nil, 204)
			w.call("POST", "decisions", decision{target: legacy.Target, Token: legacy.Token}, 400)
			require.Equal(t, crl, w.call("GET", "issuers/root/list.crl", nil, 200))
			v := w.view()
			for _, ca := range v.Issuers {
				require.Equal(t, ca.ID == "west", ca.Archived, ca.ID)
			}
			old := v.Members[0]
			require.True(t, old.Identity.Archived)
			require.True(t, old.Grant.Archived)
			w.call("GET", "members/"+peer+"/bundle", nil, 400)
			w.call("POST", "members", identity, 204)
			status := 200
			if revoked {
				status = 400
			}
			w.call("POST", "members", memberInput{Name: "pair", Issuer: "east", Generate: true}, status)
		})
	}
}

func TestRetireDelegationBranch(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	for _, ca := range w.view().Issuers {
		require.NotContains(t, ca.Actions, "retire")
		w.call("POST", "decisions", decision{target: target{"ca", ca.ID}}, 400)
	}
	w.call("POST", "issuers", authorityInput{ID: "site", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}}, 201)
	w.call("POST", "members", memberInput{Name: "branch", Issuer: "site", Generate: true}, 200)
	w.call("POST", "members", memberInput{Name: "sibling", Generate: true}, 200)
	var peer string
	for _, m := range w.view().Members {
		if m.Issuer == "site" {
			peer = m.Peer
		}
	}
	w.call("POST", "members/"+peer+"/grant", memberInput{}, 204)
	// Record a grant signed by a second issuer with the same serial as the historical site grant.
	var serial string
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error {
		m, err := read[member](tx, members, peer)
		require.NoError(t, err)
		template, err := x509.ParseCertificate(m.Grants[0].DER)
		require.NoError(t, err)
		serial = template.SerialNumber.String()
		// Let x509 set Authority Key Identifier for the new issuer.
		template.ExtraExtensions = slices.DeleteFunc(slices.Clone(template.Extensions), func(e pkix.Extension) bool {
			return e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35})
		})
		ca, err := (&issuerStore{tx: tx}).get("cluster")
		require.NoError(t, err)
		key, err := (&issuerStore{tx: tx}).signer("cluster")
		require.NoError(t, err)
		der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, template.PublicKey, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		m.Grants = append(m.Grants, leaf("cluster", cert))
		return put(tx, members, peer, m)
	}))
	oldCluster := w.call("GET", "issuers/cluster/list.crl", nil, 200)
	w.call("POST", "history/grant/"+peer+"/"+serial+"?issuer=site", nil, 204)
	require.Equal(t, oldCluster, w.call("GET", "issuers/cluster/list.crl", nil, 200))
	for _, grant := range w.details(peer).Grants {
		if grant.Serial == serial {
			require.Equal(t, grant.Issuer == "site", grant.RevokedAt != nil)
		}
	}
	w.call("POST", "members", memberInput{Name: "departed", Issuer: "site", Generate: true}, 200)
	for _, m := range w.view().Members {
		if m.Name == "departed" {
			leave := decision{target: target{"grant", m.Peer}}
			leave.Token = w.decision(leave, 200).Token
			w.decision(leave, 200)
		}
	}
	prev := w.call("GET", "issuers/site/list.crl", nil, 200)
	d := decision{target: target{"ca", "site"}}
	p := w.decision(d, 200)
	require.ElementsMatch(t, []target{{"ca", "site"}, {"grant", peer}}, p.Affected)
	d.Token = p.Token
	require.True(t, w.decision(d, 200).Completed)
	require.Equal(t, prev, w.call("GET", "issuers/site/list.crl", nil, 200))
	for _, m := range w.view().Members {
		require.False(t, m.Identity.Archived)
		if m.Name == "departed" {
			require.Equal(t, "revoked", m.Grant.State)
		} else if m.Issuer == "site" {
			require.Equal(t, "ancestor-revoked", m.Grant.State)
			require.True(t, m.Grant.Archived)
		} else {
			require.Empty(t, w.details(m.Peer).ExportIssue)
		}
	}
}

func TestGrantHandoffWaitsForOldIssuer(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	w.call("POST", "issuers", authorityInput{ID: "site", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}}, 201)
	w.call("POST", "members", memberInput{Name: "field", Generate: true}, 200)
	m := w.view().Members[0]
	path := "members/" + m.Peer
	settings := w.details(m.Peer).Settings
	rule := deploycfg.Forward{Protocol: "tcp", Listen: netip.AddrPortFrom(m.Addresses.IPv4, 80).String(), Target: "127.0.0.1:8080"}
	settings.Forwards.MeshToHost = []deploycfg.Forward{rule}
	w.call("PUT", path+"/deployment", map[string]any{"Settings": settings}, 204)
	// Produce the offline issuer's response separately from the workspace's accepted list.
	tx, err := w.db.Begin(true)
	require.NoError(t, err)
	_, err = (&issuerStore{tx: tx}).publishCRL("cluster", nil, m.Grant.Serial)
	require.NoError(t, err)
	a, err := read[authority](tx, authorities, "cluster")
	require.NoError(t, err)
	signed := bytes.Clone(a.CRL)
	require.NoError(t, tx.Rollback())
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("cluster")) }))
	d := decision{target: target{"grant", m.Peer}, Change: &memberInput{Name: "field", Issuer: "site", IPv4: netip.MustParseAddr("10.13.0.42"), IPv6: m.Addresses.IPv6}}
	preview := w.decision(d, 200)
	require.Equal(t, []deploycfg.Forward{rule}, preview.RemovedForwards)
	d.Token = preview.Token
	require.False(t, w.decision(d, 200).Completed)
	waiting := w.view().Members[0]
	require.Equal(t, "cluster", waiting.Issuer)
	require.NotContains(t, waiting.Identity.Actions, "retire")
	// A second site member cannot claim the address reserved for the pending grant.
	other := memberInput{Name: "other", Issuer: "site", Generate: true, IPv4: d.Change.IPv4}
	require.Contains(t, string(w.call("POST", "members", other, 400)), "unavailable member address")
	// The replacement's own CRL must remain reachable before the mesh starts.
	source := map[string]string{"URL": "http://10.13.0.1/site.crl", "Via": "mesh"}
	require.Contains(t, string(w.call("PUT", "issuers/site/source", source, 400)), "local certificate chain")
	require.Equal(t, settings.Forwards, w.details(m.Peer).Settings.Forwards)
	w.call("GET", path+"/bundle", nil, 400)
	w.call("POST", path+"/identity", memberInput{}, 204)
	newIdentity := w.view().Members[0].Identity.Serial
	require.NotEqual(t, m.Identity.Serial, newIdentity)
	w.call("POST", "issuers/cluster/crl", map[string]string{"CRL": string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: signed}))}, 204)
	after := w.view().Members[0]
	require.Equal(t, "site", after.Issuer)
	require.Equal(t, d.Change.IPv4, after.Addresses.IPv4)
	require.Equal(t, newIdentity, after.Identity.Serial)
	detail := w.details(m.Peer)
	require.NotNil(t, detail.Grants[0].RevokedAt)
	require.Empty(t, detail.Settings.Forwards.MeshToHost)
	require.Empty(t, detail.ExportIssue)
	w.call("GET", path+"/bundle", nil, 200)
}

func TestReadmissionPreservesIdentityAndWithdrawnGrant(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	in := memberInput{Name: "edge", Generate: true, Routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	in.Settings.Relay = true
	in.Settings.Routes.Advertise = in.Routes
	originalPeers := []string{"tcp://[2001:db8::5]:443", "udp://192.0.2.1:4242"}
	currentPeers := []string{"tcp://192.0.2.2:443"}
	in.Settings.StaticPeers = []string{"tcp://192.0.2.5:443", "tcp://[2001:0db8::5]:443"}
	w.call("PUT", "cluster/defaults", map[string]any{"StaticPeers": originalPeers}, 204)
	w.call("POST", "members", in, 200)
	original := w.view().Members[0]
	path := "members/" + original.Peer
	op := decision{target: target{"grant", original.Peer}}
	op.Token = w.decision(op, 200).Token
	require.True(t, w.decision(op, 200).Completed)
	w.call("PUT", "cluster/defaults", map[string]any{"StaticPeers": currentPeers}, 204)
	w.call("POST", path+"/identity", memberInput{}, 204)
	left := w.view().Members[0]
	require.Equal(t, []string{"tcp://192.0.2.5:443", "tcp://[2001:db8::5]:443", "udp://192.0.2.1:4242"}, w.details(left.Peer).Settings.StaticPeers)
	require.NotEqual(t, original.Identity.Serial, left.Identity.Serial)
	require.Contains(t, left.Identity.Actions, "readmit")
	w.call("GET", path+"/bundle", nil, 400)
	w.call("POST", path+"/grant", memberInput{}, 400)
	w.call("POST", path+"/readmit", memberInput{Issuer: "missing"}, 400)
	require.True(t, w.view().Members[0].Grant.Archived)
	w.call("POST", path+"/readmit", memberInput{Name: "returned", Issuer: "cluster"}, 204)
	joined := w.view().Members[0]
	detail := w.details(joined.Peer)
	require.Equal(t, left.Identity.Serial, joined.Identity.Serial)
	require.NotEqual(t, original.Grant.Serial, joined.Grant.Serial)
	require.False(t, detail.Settings.Relay)
	require.Empty(t, detail.Settings.Routes.Advertise)
	require.Empty(t, detail.Routes)
	require.Empty(t, detail.Settings.StaticPeers)
	files := unzip(t, w.call("GET", path+"/bundle", nil, 200))
	var cfg deploycfg.Deployment
	require.NoError(t, yaml.Unmarshal(files["node.yml"], &cfg))
	require.Equal(t, currentPeers, cfg.StaticPeers)
	require.Len(t, detail.Grants, 2)
	require.Equal(t, original.Grant.Serial, detail.Grants[0].Serial)
	require.NotNil(t, detail.Grants[0].RevokedAt)
	require.Equal(t, "returned", joined.Grant.SignedName)
	w.call("POST", path+"/readmit", memberInput{}, 400)
}

func TestGrantWithAdditionalCRLSubscription(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := testWorkspace(t)
		w.seed()
		w.call("PUT", "issuers/root/source", map[string]string{"URL": "https://pki.example/root.crl"}, 204)
		w.call("POST", "members", memberInput{Name: "edge", Generate: true}, 200)
		w.call("POST", "issuers", authorityInput{ID: "west", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}}, 201)
		m := w.view().Members[0]
		path := "members/" + m.Peer
		w.call("PUT", path+"/deployment", map[string]any{"Settings": w.details(m.Peer).Settings, "ExtraIssuers": []string{"west"}}, 204)
		require.Contains(t, string(w.call("GET", path+"/bundle", nil, 400)), "west")
		before := w.view().Members[0]
		require.Contains(t, w.details(m.Peer).ExportIssue, "west")
		require.Contains(t, before.Grant.Actions, "renew")
		require.Contains(t, before.Grant.Actions, "replace")
		w.call("POST", path+"/grant", memberInput{}, 204)
		change := decision{target: target{"grant", m.Peer}, Change: &memberInput{Name: "edge-new", Issuer: "cluster", IPv4: m.Addresses.IPv4, IPv6: m.Addresses.IPv6}}
		change.Token = w.decision(change, 200).Token
		require.True(t, w.decision(change, 200).Completed)
		after := w.view().Members[0]
		require.NotEqual(t, m.Grant.Serial, after.Grant.Serial)
		require.Contains(t, after.Grant.HistoryKeys, m.Grant.Serial)
		require.Contains(t, w.details(m.Peer).ExportIssue, "west")
		grant := w.call("GET", path+"/grant.pem", nil, 200)
		chain, err := pki.ParseCertificatesPEM(grant)
		require.NoError(t, err)
		require.Len(t, chain, 2)
		require.Equal(t, "cluster", chain[1].Subject.CommonName)
		const url = "http://10.13.0.1/west.crl"
		w.call("PUT", "issuers/west/source", map[string]string{"URL": url, "Via": "mesh"}, 204)
		require.Empty(t, w.details(m.Peer).ExportIssue)
		change.Change.Issuer = "west"
		change.Token = ""
		require.Contains(t, string(w.call("POST", "decisions", change, 400)), "local certificate chain")
		// Only the root distributes its list. The cluster still owns its local revocations.
		time.Sleep(31 * 24 * time.Hour)
		require.Contains(t, string(w.call("GET", path+"/bundle", nil, 400)), "expired root CRL")
		w.call("POST", "issuers/root/crl", nil, 204)
		files := unzip(t, w.call("GET", path+"/bundle", nil, 200))
		require.Equal(t, grant, files["pki/grant.pem"])
		west, err := pki.ParseCertificatesPEM(files["pki/ca-west.pem"])
		require.NoError(t, err)
		var cfg deploycfg.File
		require.NoError(t, yaml.Unmarshal(files["node.yml"], &cfg))
		require.Contains(t, cfg.Revocation.CRLs, deploycfg.CRLSource{Issuer: fmt.Sprintf("%x", sha256.Sum256(west[0].Raw)), IssuerFile: "pki/ca-west.pem", MinNumber: "1", URL: url, Via: "mesh"})
		w.call("POST", "issuers/west/crl", nil, 204)
		require.Empty(t, w.details(m.Peer).ExportIssue)
		// A workspace holding only the cluster's public key needs a fresh signed list.
		require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("cluster")) }))
		require.Contains(t, string(w.call("GET", path+"/bundle", nil, 400)), "expired cluster CRL")
	})
}

func TestClusterDefaultsAndDeploymentSources(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	const shared = "tcp://[2001:db8::1]:443"
	local := []string{"tcp://[2001:0db8::1]:443", "udp://[2001:db8::1]:443"}
	w.call("POST", "members", memberInput{Name: "edge", Generate: true, Settings: deploycfg.Deployment{StaticPeers: local}}, 200)
	peer := w.view().Members[0].Peer
	path := "members/" + peer
	const extra = "udp://192.0.2.2:4242"
	w.call("PUT", "cluster/defaults", map[string]any{"StaticPeers": []string{shared, extra}}, 204)
	w.call("PUT", "issuers/cluster/source", map[string]string{"URL": "https://pki.example/cluster.crl", "Via": "host"}, 204)
	detail := w.details(peer)
	require.Equal(t, local, detail.Settings.StaticPeers)
	require.Len(t, detail.CRLs, 1)
	require.Equal(t, "cluster", detail.CRLs[0].ID)
	export := func() deploycfg.File {
		t.Helper()
		files := unzip(t, w.call("GET", path+"/bundle", nil, 200))
		var cfg deploycfg.File
		require.NoError(t, yaml.Unmarshal(files["node.yml"], &cfg))
		return cfg
	}
	cfg := export()
	require.Equal(t, []string{shared, local[1], extra}, cfg.StaticPeers)
	require.Len(t, cfg.Revocation.CRLs, len(detail.CRLs))
	for i, src := range detail.CRLs {
		require.Equal(t, src.URL, cfg.Revocation.CRLs[i].URL)
		require.Equal(t, "1", cfg.Revocation.CRLs[i].MinNumber)
	}
	w.call("PUT", "cluster/defaults", map[string]any{"StaticPeers": []string{"udp://10.13.0.7:4242"}}, 400)
	w.call("PUT", "cluster/defaults", map[string]any{"StaticPeers": []string{"tcp://192.0.2.3:443"}}, 204)
	require.Equal(t, []string{shared, local[1], "tcp://192.0.2.3:443"}, export().StaticPeers)
	detail.Settings.StaticPeers = []string{}
	w.call("PUT", path+"/deployment", map[string]any{"Settings": detail.Settings}, 204)
	require.Equal(t, []string{"tcp://192.0.2.3:443"}, export().StaticPeers)
	w.call("PUT", "issuers/cluster/source", map[string]string{"URL": "", "Via": "host"}, 204)
	require.Empty(t, w.details(peer).CRLs)
	require.Empty(t, export().Revocation.CRLs)
}

func TestExpiredIdentityRequiresReverification(t *testing.T) {
	w := testWorkspace(t)
	oldTime := time.Now().UTC().Add(-48 * time.Hour)
	signer, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	key, err := marshalSigningKey(signer, "")
	require.NoError(t, err)
	root, err := createCA(signer, authorityInput{ID: "root"}, pki.Issuer{}, oldTime)
	require.NoError(t, err)
	w.call("POST", "issuers", authorityInput{ID: "root", Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})), Key: string(key), FirstCRL: true}, 201)
	csr, _, err := requestKey(memberInput{Name: "edge", Generate: true}, member{})
	require.NoError(t, err)
	fp := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	in := memberInput{Name: "edge", IdentityOnly: true, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), Fingerprint: fmt.Sprintf("%x", fp)}
	w.call("POST", "members", in, 204)
	m := w.view().Members[0]
	// Install a genuine expired version and retain the registered CSR.
	ca := pki.Issuer{Chain: []*x509.Certificate{root}, Signer: signer}
	expired, err := ca.IssueNode(csr, fp, oldTime.Add(time.Hour), oldTime.Add(2*time.Hour))
	require.NoError(t, err)
	install := func() error {
		return w.db.Update(func(tx *bolt.Tx) error {
			rec, e := read[member](tx, members, m.Peer)
			if e != nil {
				return e
			}
			rec.Node = expired.Raw
			return put(tx, members, m.Peer, rec)
		})
	}
	require.NoError(t, install())
	path := "members/" + m.Peer
	require.Contains(t, w.view().Members[0].Identity.Actions, "reissue")
	w.call("POST", path+"/identity", in, 400)
	w.call("POST", path+"/reissue", memberInput{}, 400)
	w.call("POST", path+"/reissue", in, 204)
	require.Equal(t, "active", w.view().Members[0].Identity.State)
	require.NoError(t, install())
	fresh, err := ca.IssueNode(csr, fp, time.Now().Add(-time.Hour), time.Now().AddDate(0, 1, 0))
	require.NoError(t, err)
	imported := memberInput{NodePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fresh.Raw}))}
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("root")) }))
	w.call("POST", path+"/reissue", imported, 204)
	require.Equal(t, fresh.SerialNumber.String(), w.view().Members[0].Identity.Serial)
	require.NoError(t, install())
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Put([]byte("root"), key) }))
	w.call("POST", "issuers/root/crl", map[string]string{"Serial": expired.SerialNumber.String()}, 204)
	w.call("POST", path+"/reissue", in, 400)
	require.NotContains(t, w.view().Members[0].Identity.Actions, "reissue")
}
