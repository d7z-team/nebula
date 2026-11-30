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
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"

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
	files := unzip(t, w.call("POST", "members?cluster=cluster", in, 200))
	m := w.view().Members[0]
	path := "members/" + m.Peer
	settings := w.details(m.Peer).Settings
	settings.Interface.MTU = 1410
	dual := deploycfg.Forward{Protocol: "udp", Listen: ":53", Target: "127.0.0.1:5353"}
	primary := deploycfg.Forward{Protocol: "tcp", Listen: netip.AddrPortFrom(m.Memberships[0].Addresses.IPv4, 53).String(), Target: dual.Target}
	service := deploycfg.Forward{Protocol: "udp", Listen: netip.AddrPortFrom(vip, 53).String(), Target: dual.Target}
	conflictingGateway := netip.MustParseAddr("10.13.0.42")
	settings.Routes.Accept = waysplice.ImportedRoutes{{Prefix: allowed, Via: conflictingGateway}}
	settings.PathPolicy.Peers = map[string]string{"fd13:0::42": "relay-only"}
	settings.Forwards.MeshToHost = []deploycfg.Forward{dual, primary, service}
	settings.Forwards.HostToMesh = []deploycfg.Forward{{Protocol: "udp", Listen: "127.0.0.1:1053", Target: service.Listen}}
	settings.StaticPeers = []string{"udp://192.0.2.8:4242"}
	w.call("PUT", path+"/deployment?cluster=cluster", map[string]any{"Settings": settings}, 204)
	conflict := settings
	conflict.Forwards.MeshToHost = slices.Concat(settings.Forwards.MeshToHost, []deploycfg.Forward{{Protocol: "udp", Listen: primary.Listen, Target: dual.Target}})
	require.Contains(t, string(w.call("PUT", path+"/deployment?cluster=cluster", map[string]any{"Settings": conflict}, 400)), "duplicate")
	require.Equal(t, settings.Forwards, w.details(m.Peer).Settings.Forwards)
	saved := w.view().Members[0]
	require.Equal(t, m.Identity.Serial, saved.Identity.Serial)
	require.Equal(t, m.Memberships[0].Grant.Serial, saved.Memberships[0].Grant.Serial)
	settings.Routes.Advertise = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	w.call("PUT", path+"/deployment?cluster=cluster", map[string]any{"Settings": settings}, 400)
	require.Equal(t, []netip.Prefix{enabled}, w.details(m.Peer).Settings.Routes.Advertise)
	identity := files["pki/node.pem"]
	grant := files["pki/grant.pem"]
	w.call("POST", path+"/identity", memberInput{}, 204)
	files = unzip(t, w.call("GET", path+"/bundle?cluster=cluster", nil, 200))
	require.NotEqual(t, identity, files["pki/node.pem"])
	require.Equal(t, grant, files["pki/grant.pem"])
	w.call("POST", path+"/grant?cluster=cluster", memberInput{}, 204)
	files = unzip(t, w.call("GET", path+"/bundle?cluster=cluster", nil, 200))
	require.NotEqual(t, grant, files["pki/grant.pem"])
	require.Contains(t, string(files["node.yml"]), enabled.String())
	history := w.details(m.Peer)
	require.Len(t, history.Identities, 2)
	require.Len(t, history.Grants, 2)
	next := memberInput{Name: "edge", Issuer: "site", IPv4: conflictingGateway, IPv6: m.Memberships[0].Addresses.IPv6, Routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}}
	change := decision{target: target{Kind: "grant", ID: m.Peer, Cluster: "cluster"}, Change: &next}
	require.Contains(t, string(w.call("POST", "decisions", change, 400)), "192.0.2.0/24")
	next.IPv4 = netip.MustParseAddr("10.13.0.41")
	next.IPv6 = netip.MustParseAddr("fd13::42")
	require.Contains(t, string(w.call("POST", "decisions", change, 400)), "connection rule for fd13::42")
	next.IPv6 = m.Memberships[0].Addresses.IPv6
	preview := w.decision(change, 200)
	require.Equal(t, []netip.Prefix{enabled}, preview.RemovedRoutes)
	require.Equal(t, []deploycfg.Forward{primary, service}, preview.RemovedForwards)
	require.Len(t, preview.Versions["cluster"], 2)
	w.call("POST", path+"/grant?cluster=cluster", memberInput{}, 204)
	change.Token = preview.Token
	updated := w.decision(change, 409)
	require.Len(t, updated.Versions["cluster"], 3)
	change.Token = updated.Token
	result := w.decision(change, 200)
	require.True(t, result.Completed)
	require.Equal(t, result, w.decision(change, 200))
	current := w.view().Members[0]
	require.Equal(t, next.IPv4, current.Memberships[0].Addresses.IPv4)
	after := w.details(m.Peer)
	require.Empty(t, after.Settings.Routes.Advertise)
	require.Empty(t, after.Settings.AnycastIPs)
	require.Equal(t, []deploycfg.Forward{dual}, after.Settings.Forwards.MeshToHost)
	require.Equal(t, settings.Forwards.HostToMesh, after.Settings.Forwards.HostToMesh)
	require.Empty(t, after.ExportIssue)
	in.IPv4 = m.Memberships[0].Addresses.IPv4
	w.call("POST", "members?cluster=cluster", in, 400)
	// Inject a failure in the second local issuer after the first list was written.
	retire := decision{target: target{Kind: "identity", ID: m.Peer}}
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
	require.True(t, current.Memberships[0].Grant.Archived)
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
		until, e := time.Parse(time.RFC3339Nano, string(tx.Bucket([]byte(holds)).Get(addressKey("cluster", m.Memberships[0].Addresses.IPv4))))
		require.NoError(t, e)
		require.Equal(t, history.Grants[2].Until, until)
		past, e := time.Now().Add(-time.Minute).MarshalText()
		if e != nil {
			return e
		}
		return tx.Bucket([]byte(holds)).Put(addressKey("cluster", m.Memberships[0].Addresses.IPv4), past)
	}))
	w.call("POST", "members?cluster=cluster", in, 200)
}

func TestOfflineRootAndExternalWithdrawal(t *testing.T) {
	signing := testWorkspace(t)
	signing.seed()
	original := unzip(t, signing.call("POST", "members?cluster=cluster", memberInput{Name: "edge", Generate: true}, 200))
	existing := signing.view().Members[0]
	local := testWorkspace(t)
	var csrText string
	require.NoError(t, signing.db.View(func(tx *bolt.Tx) error {
		m, e := readMember(tx, existing.Peer, "")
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
	rootURL := "https://identity.example/renewal"
	const grantURL = "https://cluster.example/renewal"
	local.call("PUT", "workspace/service", map[string]string{"URL": grantURL}, 204)
	local.call("PUT", "issuers/root/service", map[string]string{"URL": rootURL}, 204)
	policy := &renewalPermission{Enabled: true}
	local.call("POST", "members", memberInput{Name: "edge", IdentityOnly: true, NodePEM: string(original["pki/node.pem"]), IdentityRenewal: policy}, 204)
	require.Empty(t, local.view().Members[0].Memberships)
	path := "members/" + existing.Peer
	until := time.Now().Add(time.Hour)
	local.call("PUT", path+"/renewal/identity", renewalPermission{Enabled: true, Until: &until}, 400)
	local.call("POST", path+"/grant?cluster=cluster", memberInput{CSR: csrText, Fingerprint: existing.Peer, GrantRenewal: policy}, 204)
	first := unzip(t, local.call("GET", path+"/bundle?cluster=cluster", nil, 200))
	var config deploycfg.File
	require.NoError(t, yaml.Unmarshal(first["node.yml"], &config))
	require.Equal(t, grantURL, config.PKI.Service)
	require.ElementsMatch(t, []string{"identity", "grant"}, config.PKI.Renew)
	var rules map[string]deploycfg.IssuerRule
	require.NoError(t, yaml.Unmarshal(first[config.PKI.IssuersFile], &rules))
	for _, ca := range local.view().Issuers {
		rule := rules[ca.Fingerprint]
		if ca.ID == "root" {
			require.Equal(t, &rootURL, rule.Service)
		} else {
			require.Nil(t, rule.Service)
		}
	}
	local.call("PUT", "workspace/service", map[string]string{"URL": ""}, 204)
	details := local.details(existing.Peer)
	require.True(t, details.GrantRenewal.Enabled)
	require.Contains(t, details.Services, sourceView{ID: "root", OnPath: true, Service: rootURL})
	local.call("POST", path+"/grant?cluster=cluster", memberInput{}, 204)
	local.call("GET", path+"/bundle?cluster=cluster", nil, 400)
	local.call("PUT", "workspace/service", map[string]string{"URL": grantURL}, 204)
	second := unzip(t, local.call("GET", path+"/bundle?cluster=cluster", nil, 200))
	require.Equal(t, first["pki/node.pem"], second["pki/node.pem"])
	require.NotEqual(t, first["pki/grant.pem"], second["pki/grant.pem"])
	retire := decision{target: target{Kind: "identity", ID: existing.Peer}}
	retire.Token = local.decision(retire, 200).Token
	pending := local.decision(retire, 200)
	require.False(t, pending.Completed)
	require.Len(t, pending.External["root"], 1)
	require.Equal(t, pending, local.decision(retire, 200))
	require.Len(t, local.view().Pending, 1)
	local.call("GET", path+"/bundle?cluster=cluster", nil, 400)
	local.call("POST", path+"/grant?cluster=cluster", memberInput{}, 400)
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
	old := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
			_, _ = w.Write(final)
		case <-r.Context().Done():
		}
	}))
	defer old.Close()
	current := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(final) }))
	defer current.Close()
	source := func(url string) {
		local.call("PUT", "issuers/root/service", map[string]any{"URL": url}, 204)
	}
	source(old.URL)
	done := make(chan struct{})
	go func() { defer close(done); local.refreshCRLs(old.Client()) }()
	<-started
	source(current.URL)
	close(release)
	<-done
	require.Len(t, local.view().Pending, 1)
	local.CertificateHandler()
	require.Eventually(t, func() bool { return len(local.view().Pending) == 0 }, 3*time.Second, 5*time.Millisecond)
	install(final, 204)
	view := local.view()
	require.Empty(t, view.Pending)
	require.True(t, view.Members[0].Memberships[0].Grant.Archived)
	require.True(t, view.Members[0].Identity.Archived)
	require.True(t, local.decision(retire, 200).Completed)
}

func TestRetireDelegationBranch(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	require.NotContains(t, w.view().Issuers[1].Actions, "retire")
	w.call("POST", "decisions", decision{target: target{Kind: "ca", ID: "root"}}, 400)
	w.call("POST", "issuers", authorityInput{ID: "site", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}}, 201)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "branch", Issuer: "site", Generate: true}, 200)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "sibling", Generate: true}, 200)
	var peer string
	for _, m := range w.view().Members {
		if m.Memberships[0].Issuer == "site" {
			peer = m.Peer
		}
	}
	w.call("POST", "members/"+peer+"/grant?cluster=cluster", memberInput{}, 204)
	// Record a grant signed by a second issuer with the same serial as the historical site grant.
	var serial string
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error {
		m, err := readMember(tx, peer, "cluster")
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
		m.Grants = append(m.Grants, recordLeafVersion("cluster", cert))
		return m.saveMembership(tx, peer)
	}))
	oldCluster := w.call("GET", "issuers/cluster/list.crl", nil, 200)
	w.call("POST", "history/grant/"+peer+"/"+serial+"?issuer=site&cluster=cluster", nil, 204)
	require.Equal(t, oldCluster, w.call("GET", "issuers/cluster/list.crl", nil, 200))
	for _, grant := range w.details(peer).Grants {
		if grant.Serial == serial {
			require.Equal(t, grant.Issuer == "site", grant.RevokedAt != nil)
		}
	}
	w.call("POST", "members?cluster=cluster", memberInput{Name: "departed", Issuer: "site", Generate: true}, 200)
	for _, m := range w.view().Members {
		if m.Identity.Name == "departed" {
			leave := decision{target: target{Kind: "grant", ID: m.Peer, Cluster: "cluster"}}
			leave.Token = w.decision(leave, 200).Token
			w.decision(leave, 200)
		}
	}
	prev := w.call("GET", "issuers/site/list.crl", nil, 200)
	d := decision{target: target{Kind: "ca", ID: "site"}}
	p := w.decision(d, 200)
	require.ElementsMatch(t, []target{{Kind: "ca", ID: "site"}, {Kind: "grant", ID: peer, Cluster: "cluster"}}, p.Affected)
	d.Token = p.Token
	require.True(t, w.decision(d, 200).Completed)
	require.Equal(t, prev, w.call("GET", "issuers/site/list.crl", nil, 200))
	for _, m := range w.view().Members {
		require.False(t, m.Identity.Archived)
		if m.Identity.Name == "departed" {
			require.Equal(t, "revoked", m.Memberships[0].Grant.State)
		} else if m.Memberships[0].Issuer == "site" {
			require.Equal(t, "ancestor-revoked", m.Memberships[0].Grant.State)
			require.True(t, m.Memberships[0].Grant.Archived)
		} else {
			require.Empty(t, w.details(m.Peer).ExportIssue)
		}
	}
}

func TestGrantHandoffWaitsForOldIssuer(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	w.call("POST", "issuers", authorityInput{ID: "site", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}}, 201)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "field", Generate: true}, 200)
	m := w.view().Members[0]
	path := "members/" + m.Peer
	settings := w.details(m.Peer).Settings
	rule := deploycfg.Forward{Protocol: "tcp", Listen: netip.AddrPortFrom(m.Memberships[0].Addresses.IPv4, 80).String(), Target: "127.0.0.1:8080"}
	settings.Forwards.MeshToHost = []deploycfg.Forward{rule}
	w.call("PUT", path+"/deployment?cluster=cluster", map[string]any{"Settings": settings}, 204)
	// Produce the offline issuer's response separately from the workspace's accepted list.
	tx, err := w.db.Begin(true)
	require.NoError(t, err)
	_, err = (&issuerStore{tx: tx}).publishCRL("cluster", nil, m.Memberships[0].Grant.Serial)
	require.NoError(t, err)
	a, err := read[authority](tx, authorities, "cluster")
	require.NoError(t, err)
	signed := bytes.Clone(a.CRL)
	require.NoError(t, tx.Rollback())
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("cluster")) }))
	d := decision{target: target{Kind: "grant", ID: m.Peer, Cluster: "cluster"}, Change: &memberInput{Name: "field", Issuer: "site", IPv4: netip.MustParseAddr("10.13.0.42"), IPv6: m.Memberships[0].Addresses.IPv6}}
	d.Change.Issuer = "unregistered"
	require.Contains(t, string(w.call("POST", "decisions", d, 400)), "unregistered")
	d.Change.Issuer = "site"
	preview := w.decision(d, 200)
	require.Equal(t, []deploycfg.Forward{rule}, preview.RemovedForwards)
	d.Token = preview.Token
	require.False(t, w.decision(d, 200).Completed)
	waiting := w.view().Members[0]
	require.Equal(t, "cluster", waiting.Memberships[0].Issuer)
	require.NotContains(t, waiting.Identity.Actions, "retire")
	// A second site member cannot claim the address reserved for the pending grant.
	other := memberInput{Name: "other", Issuer: "site", Generate: true, IPv4: d.Change.IPv4}
	require.Contains(t, string(w.call("POST", "members?cluster=cluster", other, 400)), "unavailable member address")
	require.Equal(t, settings.Forwards, w.details(m.Peer).Settings.Forwards)
	w.call("GET", path+"/bundle?cluster=cluster", nil, 400)
	w.call("POST", path+"/identity", memberInput{}, 204)
	newIdentity := w.view().Members[0].Identity.Serial
	require.NotEqual(t, m.Identity.Serial, newIdentity)
	w.call("POST", "issuers/cluster/crl", map[string]string{"CRL": string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: signed}))}, 204)
	after := w.view().Members[0]
	require.Equal(t, "site", after.Memberships[0].Issuer)
	require.Equal(t, d.Change.IPv4, after.Memberships[0].Addresses.IPv4)
	require.Equal(t, newIdentity, after.Identity.Serial)
	detail := w.details(m.Peer)
	require.NotNil(t, detail.Grants[0].RevokedAt)
	require.Empty(t, detail.Settings.Forwards.MeshToHost)
	require.Empty(t, detail.ExportIssue)
	w.call("GET", path+"/bundle?cluster=cluster", nil, 200)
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
	w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": originalPeers}, 204)
	w.call("POST", "members?cluster=cluster", in, 200)
	original := w.view().Members[0]
	path := "members/" + original.Peer
	op := decision{target: target{Kind: "grant", ID: original.Peer, Cluster: "cluster"}}
	op.Token = w.decision(op, 200).Token
	require.True(t, w.decision(op, 200).Completed)
	w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": currentPeers}, 204)
	w.call("POST", path+"/identity", memberInput{}, 204)
	left := w.view().Members[0]
	require.Equal(t, []string{"tcp://192.0.2.5:443", "tcp://[2001:db8::5]:443", "udp://192.0.2.1:4242"}, w.details(left.Peer).Settings.StaticPeers)
	require.NotEqual(t, original.Identity.Serial, left.Identity.Serial)
	require.Contains(t, left.Memberships[0].Grant.Actions, "readmit")
	w.call("GET", path+"/bundle?cluster=cluster", nil, 400)
	w.call("POST", path+"/grant?cluster=cluster", memberInput{}, 400)
	w.call("POST", path+"/readmit?cluster=cluster", memberInput{Issuer: "missing"}, 400)
	require.True(t, w.view().Members[0].Memberships[0].Grant.Archived)
	w.call("POST", path+"/readmit?cluster=cluster", memberInput{Name: "returned", Issuer: "cluster"}, 204)
	joined := w.view().Members[0]
	detail := w.details(joined.Peer)
	require.Equal(t, left.Identity.Serial, joined.Identity.Serial)
	require.NotEqual(t, original.Memberships[0].Grant.Serial, joined.Memberships[0].Grant.Serial)
	require.False(t, detail.Settings.Relay)
	require.Empty(t, detail.Settings.Routes.Advertise)
	require.Empty(t, detail.Routes)
	require.Empty(t, detail.Settings.StaticPeers)
	files := unzip(t, w.call("GET", path+"/bundle?cluster=cluster", nil, 200))
	var cfg deploycfg.Deployment
	require.NoError(t, yaml.Unmarshal(files["node.yml"], &cfg))
	require.Equal(t, currentPeers, cfg.StaticPeers)
	require.Len(t, detail.Grants, 2)
	require.Equal(t, original.Memberships[0].Grant.Serial, detail.Grants[0].Serial)
	require.NotNil(t, detail.Grants[0].RevokedAt)
	require.Equal(t, "returned", joined.Memberships[0].Grant.SignedName)
	w.call("POST", path+"/readmit?cluster=cluster", memberInput{}, 400)
}

func TestDeploymentIssuerInheritance(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	w.call("POST", "issuers", authorityInput{ID: "west", Parent: "cluster", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}}, 201)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "edge", Generate: true}, 200)
	path := "members/" + w.view().Members[0].Peer + "/bundle?cluster=cluster"
	w.call("PUT", "cluster/cluster/defaults", map[string]any{"AdditionalIssuers": []string{"west"}}, 204)
	local, external := "https://local.example/pki", "https://external.example/pki"
	w.call("PUT", "workspace/service", map[string]string{"URL": local}, 204)
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("west")) }))
	// An external branch below a local authority starts offline.
	require.Contains(t, string(w.call("GET", path, nil, 400)), "no CRL service for issuer west")
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("cluster")) }))
	w.call("PUT", "issuers/cluster/service", map[string]string{"URL": external}, 204)
	files := unzip(t, w.call("GET", path, nil, 200))
	west, err := pki.ParseCertificatesPEM(files["pki/ca-west.pem"])
	require.NoError(t, err)
	var rules map[string]deploycfg.IssuerRule
	require.NoError(t, yaml.Unmarshal(files["pki/issuers.yml"], &rules))
	require.Equal(t, deploycfg.IssuerRule{Service: &external, Certificate: "pki/ca-west.pem", MinNumber: "1"}, rules[pkihttp.Fingerprint(west[0].Raw)])
}

func TestClusterDefaultsAndDeploymentSources(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	const shared = "tcp://[2001:db8::1]:443"
	local := []string{"tcp://[2001:0db8::1]:443", "udp://[2001:db8::1]:443"}
	w.call("POST", "members?cluster=cluster", memberInput{Name: "edge", Generate: true, Settings: deploycfg.Deployment{StaticPeers: local}}, 200)
	peer := w.view().Members[0].Peer
	path := "members/" + peer
	const extra = "udp://192.0.2.2:4242"
	w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": []string{shared, extra}}, 204)
	w.call("PUT", "workspace/service", map[string]string{"URL": "https://pki.example"}, 204)
	detail := w.details(peer)
	require.Equal(t, local, detail.Settings.StaticPeers)
	require.Len(t, detail.Services, 2)
	require.Equal(t, "cluster", detail.Services[0].ID)
	export := func() deploycfg.File {
		t.Helper()
		files := unzip(t, w.call("GET", path+"/bundle?cluster=cluster", nil, 200))
		var cfg deploycfg.File
		require.NoError(t, yaml.Unmarshal(files["node.yml"], &cfg))
		return cfg
	}
	cfg := export()
	require.Equal(t, []string{shared, local[1], extra}, cfg.StaticPeers)
	require.Equal(t, "https://pki.example", cfg.PKI.Service)
	require.Empty(t, cfg.PKI.Renew)
	for _, ca := range w.view().Issuers {
		require.Contains(t, ca.Deployments, target{Kind: "grant", ID: peer, Cluster: "cluster"})
	}
	w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": []string{"udp://10.13.0.7:4242"}}, 400)
	w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": []string{"tcp://192.0.2.3:443"}}, 204)
	require.Equal(t, []string{shared, local[1], "tcp://192.0.2.3:443"}, export().StaticPeers)
	detail.Settings.StaticPeers = []string{}
	w.call("PUT", path+"/deployment?cluster=cluster", map[string]any{"Settings": detail.Settings}, 204)
	require.Equal(t, []string{"tcp://192.0.2.3:443"}, export().StaticPeers)
	w.call("PUT", "workspace/service", map[string]any{"Offline": true}, 204)
	cfg = export()
	require.Equal(t, "offline", cfg.Revocation.Mode)
	require.Empty(t, cfg.PKI.IssuersFile)
	for _, ca := range w.view().Issuers {
		require.Empty(t, ca.Deployments)
	}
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
	csr, _, err := enrollmentCSR(memberInput{Name: "edge", Generate: true}, memberRecord{})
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
			rec, e := read[nodeIdentity](tx, identities, m.Peer)
			if e != nil {
				return e
			}
			rec.Node = expired.Raw
			return put(tx, identities, m.Peer, rec)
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

func TestCRLCapacityRollsBackWithdrawal(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	w.call("POST", "members?cluster=cluster", memberInput{Generate: true, Name: "edge"}, 200)
	member := w.view().Members[0]
	var serials []string
	for i := 1; i <= 24; i++ {
		serials = append(serials, fmt.Sprint(i))
	}
	require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { _, err := w.issuers(tx).publishCRL("root", nil, serials...); return err }))
	root := w.call("GET", "issuers/root/list.crl", nil, 200)
	cluster := w.call("GET", "issuers/cluster/list.crl", nil, 200)
	d := decision{target: target{Kind: "identity", ID: member.Peer}}
	d.Token = w.decision(d, 200).Token
	err := w.db.Update(func(tx *bolt.Tx) error {
		store := w.issuers(tx)
		store.crlLimit = len(root)
		_, err := store.decide(d)
		return err
	})
	require.ErrorIs(t, err, pki.ErrCRLTooLarge)
	require.NoError(t, w.db.View(func(tx *bolt.Tx) error {
		require.Nil(t, tx.Bucket([]byte(operations)).Get([]byte("receipt/"+d.Token)))
		return nil
	}))
	require.Empty(t, w.view().Pending)
	require.Equal(t, root, w.call("GET", "issuers/root/list.crl", nil, 200))
	require.Equal(t, cluster, w.call("GET", "issuers/cluster/list.crl", nil, 200))
	require.True(t, w.decision(d, 200).Completed)
}

func TestCRLDownloadRejectsOversizedList(t *testing.T) {
	w := httptest.NewRecorder()
	writeCRL(w, make([]byte, pki.MaxCRLBytes+1), "root.crl")
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Equal(t, pki.ErrCRLTooLarge.Error()+"\n", w.Body.String())
}
