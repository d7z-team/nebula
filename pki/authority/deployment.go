package authority

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type deployment struct {
	required  bool
	nodeChain []*x509.Certificate
	pki       deploycfg.PKI
	settings  deploycfg.Deployment
	grant     verifiedGrant
}

func (m *memberRecord) setDeployment(cfg deploycfg.Deployment) {
	m.Config = cfg
	m.Config.Interface.Mode = cmp.Or(cfg.Interface.Mode, deploycfg.DefaultMode)
}

func staticPeerURLs(cluster pki.Cluster, peers []string) ([]string, error) {
	endpoints, err := deploycfg.StaticEndpoints(peers, cluster)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, ep := range endpoints {
		urls = append(urls, ep.Network+"://"+ep.Address.String())
	}
	return urls, nil
}

func (m memberRecord) deploymentPlan(store *issuerStore) (deployment, error) {
	plan := deployment{settings: m.Config}
	cfg := store.tx.Bucket([]byte(settings))
	plan.required = cfg.Get([]byte("optionalCRL")) == nil
	peer, nodeChain, err := store.verifyIdentity(m.IdentityIssuer, m.Node, false)
	if err != nil {
		return plan, err
	}
	plan.nodeChain = nodeChain
	plan.grant, err = m.verifyMembershipGrant(store, peer)
	if err != nil {
		return plan, err
	}
	if plan.required {
		for _, path := range [][]*x509.Certificate{plan.nodeChain, plan.grant.chain} {
			for _, c := range path[:len(path)-1] {
				if !pkihttp.HasRecoveryPoint(c) {
					return plan, fmt.Errorf("%s: missing HTTPS CRL distribution point", c.Subject)
				}
			}
		}
	}
	plan.pki.Renew = make(map[string][]string)
	for _, renewal := range []struct {
		role, issuer string
		enabled      bool
	}{
		{pkihttp.Identity, m.IdentityIssuer, m.IdentityRenewal.Enabled},
		{pkihttp.Grant, m.Issuer, m.GrantRenewal.Enabled},
	} {
		if !renewal.enabled {
			continue
		}
		ca, err := store.get(renewal.issuer)
		if err != nil {
			return plan, err
		}
		if len(ca.serviceURLs) == 0 {
			return plan, fmt.Errorf("no renewal service for %s", renewal.issuer)
		}
		if plan.required && !pkihttp.HasHTTPS(ca.serviceURLs) {
			return plan, fmt.Errorf("%s: missing HTTPS renewal recovery service", renewal.issuer)
		}
		plan.pki.Renew[renewal.role] = ca.serviceURLs
	}
	cluster := plan.grant.cluster
	defaults, err := store.get(m.cluster)
	if err != nil {
		return plan, err
	}
	plan.settings.StaticPeers, err = staticPeerURLs(cluster, slices.Concat(m.Config.StaticPeers, defaults.DefaultStaticPeers))
	if err != nil {
		return plan, err
	}
	if err := plan.settings.Validate(cluster, plan.grant.identity); err != nil {
		return plan, err
	}
	return plan, nil
}

func certificatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// issuedChainPEM omits the locally installed trust anchor.
func issuedChainPEM(chain []*x509.Certificate) []byte {
	var out []byte
	for _, cert := range chain[:len(chain)-1] {
		out = append(out, certificatePEM(cert.Raw)...)
	}
	return out
}

func bundle(store *issuerStore, m memberRecord, key []byte) ([]byte, error) {
	plan, err := m.deploymentPlan(store)
	if err != nil {
		return nil, err
	}
	chain := plan.grant.chain
	files := map[string][]byte{
		"pki/node.pem":  issuedChainPEM(plan.nodeChain),
		"pki/grant.pem": issuedChainPEM(chain),
		"pki/root.pem":  certificatePEM(chain[len(chain)-1].Raw),
	}
	if len(key) > 0 {
		files["pki/node.key"] = key
	}
	cfg := deploycfg.File{Deployment: plan.settings, PKI: plan.pki, Revocation: deploycfg.Revocation{Required: &plan.required}}
	if cfg.Interface.Mode == deploycfg.DefaultMode {
		cfg.Interface.Mode = ""
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	files["node.yml"] = data
	var b bytes.Buffer
	archive := zip.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := files[name]
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0o600)
		w, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(data); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
