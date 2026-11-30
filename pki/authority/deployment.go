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
	mode     string
	pki      deploycfg.PKI
	settings deploycfg.Deployment
	grant    verifiedGrant
	issuers  []deploymentIssuer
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
	var err error
	cfg := store.tx.Bucket([]byte(settings))
	if cfg.Get([]byte("offline")) != nil {
		plan.mode = deploycfg.CRLOffline
	} else {
		plan.mode = deploycfg.CRLRequired
		plan.pki.Service = string(cfg.Get([]byte("serviceURL")))
		plan.issuers, err = m.deploymentIssuers(store)
		if err != nil {
			return plan, err
		}
	}
	for _, src := range plan.issuers {
		if src.serviceURL == "" {
			return plan, fmt.Errorf("no CRL service for issuer %s", src.id)
		}
		if src.id == "root" && m.IdentityRenewal.Enabled {
			plan.pki.Renew = append(plan.pki.Renew, pkihttp.Identity)
		}
		if src.id == m.Issuer && m.GrantRenewal.Enabled {
			plan.pki.Renew = append(plan.pki.Renew, pkihttp.Grant)
		}
	}
	slices.Sort(plan.pki.Renew)
	plan.grant, err = m.activeGrant(store)
	if err != nil {
		return plan, err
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

type deploymentIssuer struct {
	*parsedAuthority
	id     string
	onPath bool
}

func (m memberRecord) deploymentIssuers(store *issuerStore) ([]deploymentIssuer, error) {
	var issuers []deploymentIssuer
	seen := make(map[string]bool)
	cluster, err := store.get(m.cluster)
	if err != nil {
		return nil, err
	}
	for i, start := range slices.Concat([]string{m.Issuer}, cluster.AdditionalIssuers) {
		for id := start; id != "" && !seen[id]; {
			a, err := store.get(id)
			if err != nil {
				return nil, err
			}
			if i > 0 && a.Archived {
				break
			}
			issuers = append(issuers, deploymentIssuer{parsedAuthority: a, id: id, onPath: i == 0})
			seen[id] = true
			id = a.Parent
		}
	}
	return issuers, nil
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
		"pki/node.pem":  certificatePEM(m.Node),
		"pki/grant.pem": issuedChainPEM(chain),
		"pki/root.pem":  certificatePEM(chain[len(chain)-1].Raw),
	}
	if len(key) > 0 {
		files["pki/node.key"] = key
	}
	cfg := deploycfg.File{Deployment: plan.settings, PKI: plan.pki, Revocation: deploycfg.Revocation{Mode: plan.mode}}
	rules := make(map[string]deploycfg.IssuerRule)
	for _, src := range plan.issuers {
		var rule deploycfg.IssuerRule
		if src.serviceURL != cfg.PKI.Service {
			rule.Service = &src.serviceURL
		}
		rule.MinNumber = src.list.Number.String()
		if !src.onPath {
			rule.Certificate = "pki/ca-" + src.id + ".pem"
			files[rule.Certificate] = certificatePEM(src.Cert)
		}
		rules[pkihttp.Fingerprint(src.Cert)] = rule
	}
	if len(rules) > 0 {
		cfg.PKI.IssuersFile = "pki/issuers.yml"
		data, err := yaml.Marshal(rules)
		if err != nil {
			return nil, err
		}
		files[cfg.PKI.IssuersFile] = data
	}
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
