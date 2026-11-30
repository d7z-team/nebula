package authority

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	"go.yaml.in/yaml/v3"
)

func TestChaosClusterMembershipIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := testWorkspace(t)
		w.seed()
		rangePair := []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}
		w.call("POST", "issuers", authorityInput{ID: "west", Parent: "root", Network: "west", Prefixes: rangePair}, 201)
		for id, parent := range map[string]string{"east-site": "cluster", "west-site": "west"} {
			w.call("POST", "issuers", authorityInput{ID: id, Parent: parent, Prefixes: rangePair}, 201)
		}
		w.call("PUT", "workspace/service", map[string]string{"URL": "https://pki.example.org/mesh"}, 204)
		w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": []string{"udp://192.0.2.1:4242"}, "AdditionalIssuers": []string{"west-site"}}, 400)
		w.call("PUT", "cluster/cluster/defaults", map[string]any{"StaticPeers": []string{"udp://192.0.2.1:4242"}, "AdditionalIssuers": []string{"east-site"}}, 204)
		w.call("PUT", "cluster/west/defaults", map[string]any{"StaticPeers": []string{"udp://192.0.2.2:4242"}}, 204)

		in := memberInput{Name: "edge", Generate: true, IPv4: netip.MustParseAddr("10.13.0.7"), IPv6: netip.MustParseAddr("fd13::7")}
		first := unzip(t, w.call("POST", "members?cluster=cluster", in, 200))
		peer := w.view().Members[0].Peer
		path := "members/" + peer
		w.call("POST", path+"/grant?cluster=west", memberInput{Issuer: "east-site"}, 400)
		w.call("POST", path+"/grant?cluster=west", memberInput{Issuer: "west-site", IPv4: in.IPv4, IPv6: in.IPv6}, 204)
		w.call("POST", "members?cluster=west", in, 400)
		w.call("POST", "members?cluster=cluster", in, 400)

		export := func(cluster string) map[string][]byte {
			t.Helper()
			return unzip(t, w.call("GET", path+"/bundle?cluster="+cluster, nil, 200))
		}
		west := export("west")
		require.Equal(t, first["pki/node.pem"], west["pki/node.pem"])
		require.Equal(t, first["pki/root.pem"], west["pki/root.pem"])
		require.NotEqual(t, first["pki/grant.pem"], west["pki/grant.pem"])
		require.Contains(t, first, "pki/ca-east-site.pem")
		require.NotContains(t, west, "pki/ca-east-site.pem")
		for _, item := range []struct {
			files map[string][]byte
			peer  string
		}{
			{first, "udp://192.0.2.1:4242"}, {west, "udp://192.0.2.2:4242"},
		} {
			var cfg deploycfg.File
			require.NoError(t, yaml.Unmarshal(item.files["node.yml"], &cfg))
			require.Equal(t, []string{item.peer}, cfg.StaticPeers)
			require.Empty(t, cfg.PKI.Renew)
			dir := t.TempDir()
			for file, data := range item.files {
				path := filepath.Join(dir, file)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
				require.NoError(t, os.WriteFile(path, data, 0o600))
			}
			if item.files["pki/node.key"] == nil {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "pki/node.key"), first["pki/node.key"], 0o600))
			}
			require.NoError(t, service.Check(t.Context(), filepath.Join(dir, "node.yml"), service.Options{}))
		}

		time.Sleep(2 * time.Hour)
		// Put both grants inside their renewal window. This isolates the signed
		// target selection from timing, which is covered by the HTTPS proxy test.
		require.NoError(t, w.db.Update(func(tx *bolt.Tx) error {
			store := w.issuers(tx)
			for _, cluster := range []string{"cluster", "west"} {
				m, err := readMember(tx, peer, cluster)
				require.NoError(t, err)
				csr, err := x509.ParseCertificateRequest(m.CSR)
				require.NoError(t, err)
				old, err := m.activeGrant(store)
				require.NoError(t, err)
				signer, err := store.signer(m.Issuer)
				require.NoError(t, err)
				ca := pki.Issuer{Chain: old.chain[1:], Signer: signer}
				now := time.Now()
				leaf, err := ca.IssueGrant(csr, pki.Enrollment{
					Name: "edge", PublicKeyHash: old.identity.ID, IPv4: in.IPv4, IPv6: in.IPv6,
					Scope: old.identity.Scope, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Minute),
				})
				require.NoError(t, err)
				m.Grant, m.GrantRenewal.Enabled = leaf.Raw, true
				require.NoError(t, m.saveMembership(tx, peer))
			}
			east, err := readMember(tx, peer, "cluster")
			require.NoError(t, err)
			west, err := readMember(tx, peer, "west")
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(east.CSR)
			require.NoError(t, err)
			a, err := store.get("west")
			require.NoError(t, err)
			binding := pkihttp.Binding{Role: pkihttp.Grant, Authority: pkihttp.Digest(a.Cert), Target: pkihttp.Digest(east.Grant)}
			_, err = store.renew(csr, binding, east.Node)
			require.ErrorContains(t, err, "unknown previous version")
			binding.Target = pkihttp.Digest(west.Grant)
			renewed, err := store.renew(csr, binding, west.Node)
			require.NoError(t, err)
			newWest, err := pki.ParseCertificatesPEM(renewed)
			require.NoError(t, err)
			require.NotEqual(t, west.Grant, newWest[0].Raw)
			stillEast, err := readMember(tx, peer, "cluster")
			require.NoError(t, err)
			require.Equal(t, east.Grant, stillEast.Grant)
			return nil
		}))

		// The old east issuer delivers its CRL after an independent west renewal.
		var list []byte
		tx, err := w.db.Begin(true)
		require.NoError(t, err)
		east, err := readMember(tx, peer, "cluster")
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(east.Grant)
		require.NoError(t, err)
		_, err = w.issuers(tx).publishCRL("cluster", nil, cert.SerialNumber.String())
		require.NoError(t, err)
		a, err := read[authority](tx, authorities, "cluster")
		require.NoError(t, err)
		list = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: a.CRL})
		require.NoError(t, tx.Rollback())
		require.NoError(t, w.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(signers)).Delete([]byte("cluster")) }))
		retire := decision{target: target{Kind: "grant", ID: peer, Cluster: "cluster"}}
		retire.Token = w.decision(retire, 200).Token
		require.False(t, w.decision(retire, 200).Completed)
		w.call("POST", path+"/grant?cluster=west", memberInput{}, 204)
		before := export("west")
		w.call("POST", "issuers/cluster/crl", map[string]string{"CRL": string(list)}, 204)
		require.True(t, w.decision(retire, 200).Completed)
		require.Equal(t, before, export("west"))
		w.call("GET", path+"/bundle?cluster=cluster", nil, 400)

		stopWest := decision{target: target{Kind: "ca", ID: "west"}}
		stopWest.Token = w.decision(stopWest, 200).Token
		require.True(t, w.decision(stopWest, 200).Completed)
		row := w.view().Members[0]
		require.False(t, row.Identity.Archived)
		require.True(t, row.Memberships[1].Grant.Archived)
		root, err := pki.ParseCertificatesPEM(first["pki/root.pem"])
		require.NoError(t, err)
		crl, err := pki.ParseFullCRL(w.call("GET", "issuers/root/list.crl", nil, 200), root[0])
		require.NoError(t, err)
		chain, err := pki.ParseCertificatesPEM(west["pki/grant.pem"])
		require.NoError(t, err)
		require.Contains(t, revocationTimes(crl), chain[len(chain)-1].SerialNumber.String())
	})
}

func TestRetireIdentityAcrossClusters(t *testing.T) {
	w := testWorkspace(t)
	w.seed()
	w.call("POST", "issuers", authorityInput{ID: "west", Parent: "root", Network: "west", Prefixes: []netip.Prefix{
		netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64"),
	}}, 201)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "edge", Generate: true}, 200)
	peer := w.view().Members[0].Peer
	w.call("POST", "members/"+peer+"/grant?cluster=west", memberInput{}, 204)
	retire := decision{target: target{Kind: "identity", ID: peer}}
	plan := w.decision(retire, 200)
	require.Len(t, plan.Affected, 3)
	retire.Token = plan.Token
	require.True(t, w.decision(retire, 200).Completed)
	row := w.view().Members[0]
	require.True(t, row.Identity.Archived)
	for _, m := range row.Memberships {
		require.True(t, m.Grant.Archived)
	}
}
