package authority

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"

	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/pki"

	bolt "go.etcd.io/bbolt"
	"go.yaml.in/yaml/v3"
)

type deployment struct {
	settings deploycfg.Deployment
	grant    verifiedGrant
	issuers  []deploymentIssuer
}

func (m *member) setDeployment(cfg deploycfg.Deployment, extra []string) {
	m.Config = cfg
	m.Config.Interface.Mode = cmp.Or(cfg.Interface.Mode, deploycfg.DefaultMode)
	slices.Sort(extra)
	m.ExtraIssuers = slices.Compact(extra)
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

func (m member) deploymentPlan(store *issuerStore, exporting bool) (deployment, error) {
	plan := deployment{settings: m.Config}
	var err error
	plan.issuers, err = m.deploymentIssuers(store)
	if err != nil {
		return plan, err
	}
	plan.grant, err = m.activeGrant(store)
	if err != nil {
		return plan, err
	}
	cluster := plan.grant.cluster
	defaults, err := store.get("cluster")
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
	for _, s := range plan.issuers {
		if err := s.validateSource(cluster, plan.settings.Interface.Mode, exporting); err != nil {
			return plan, fmt.Errorf("%s: %w", s.id, err)
		}
	}
	return plan, nil
}

type deploymentIssuer struct {
	*parsedAuthority
	id     string
	onPath bool
}

func (s deploymentIssuer) validateSource(cluster pki.Cluster, mode string, exporting bool) error {
	if s.URL == "" {
		if exporting && !s.onPath {
			return errors.New("configure the download URL for the additional CRL subscription")
		}
		return nil
	}
	if s.onPath && s.Via == "mesh" {
		return errors.New("the local certificate chain requires a host CRL URL")
	}
	return (deploycfg.CRLSource{URL: s.URL, Via: s.Via}).Validate(cluster, mode)
}

func (m member) deploymentIssuers(store *issuerStore) ([]deploymentIssuer, error) {
	var issuers []deploymentIssuer
	seen := make(map[string]bool)
	for id := m.Issuer; id != ""; {
		a, err := store.get(id)
		if err != nil {
			return nil, err
		}
		issuers = append(issuers, deploymentIssuer{parsedAuthority: a, id: id, onPath: true})
		seen[id] = true
		id = a.Parent
	}
	for _, id := range m.ExtraIssuers {
		if seen[id] {
			continue
		}
		a, err := store.get(id)
		if err != nil {
			return nil, err
		}
		issuers = append(issuers, deploymentIssuer{parsedAuthority: a, id: id})
		seen[id] = true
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

func bundle(store *issuerStore, m member, key []byte) ([]byte, error) {
	plan, err := m.deploymentPlan(store, true)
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
	cfg := deploycfg.File{Deployment: plan.settings}
	for _, src := range plan.issuers {
		if src.id == "root" && m.IdentityRenewal.Enabled {
			cfg.Renewal.Identity = src.RenewalURL
		}
		if src.id == m.Issuer && m.GrantRenewal.Enabled {
			cfg.Renewal.Grant = src.RenewalURL
		}
		if src.URL == "" {
			continue
		}
		spec := deploycfg.CRLSource{
			Issuer: fmt.Sprintf("%x", sha256.Sum256(src.Cert)), URL: src.URL, Via: src.Via, MinNumber: src.list.Number.String(),
		}
		if spec.Via == "host" {
			spec.Via = ""
		}
		if !src.onPath {
			spec.IssuerFile = "pki/ca-" + src.id + ".pem"
			files[spec.IssuerFile] = certificatePEM(src.Cert)
		}
		cfg.Revocation.CRLs = append(cfg.Revocation.CRLs, spec)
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

func setCRLSource(tx *bolt.Tx, id string, src deploycfg.CRLSource, syncCRL bool) error {
	store := issuerStore{tx: tx}
	a, err := store.get(id)
	if err != nil {
		return err
	}

	if syncCRL && (src.URL == "" || src.Via == "mesh" || a.Archived || tx.Bucket([]byte(signers)).Get([]byte(id)) != nil) {
		return errors.New("workspace CRL subscription requires an external issuer and host download URL")
	}
	a.SyncCRL = syncCRL
	a.URL, a.Via = src.URL, src.Via
	if a.URL == "" {
		a.Via = ""
		return put(tx, authorities, id, a.authority)
	}
	var cluster pki.Cluster
	if a.Via == "mesh" {
		rec, err := store.get("cluster")
		if err != nil {
			return err
		}
		cluster, err = pki.ReadClusterCA(rec.cert)
		if err != nil {
			return err
		}
	}
	source := deploymentIssuer{parsedAuthority: a, id: id, onPath: id == "root" || id == "cluster"}
	if err := source.validateSource(cluster, deploycfg.DefaultMode, false); err != nil {
		return err
	}
	if a.Via != "mesh" {
		return put(tx, authorities, id, a.authority)
	}

	branch, err := issuerBranch(tx, id)
	if err != nil {
		return err
	}
	waiting, err := pendingDecisions(tx)
	if err != nil {
		return err
	}
	incoming := make(map[string]bool)
	for _, op := range waiting {
		if op.Replacement != nil && branch[op.Replacement.Issuer] {
			incoming[op.Target.ID] = true
		}
	}
	err = tx.Bucket([]byte(members)).ForEach(func(key, v []byte) error {
		var m member
		if err := json.Unmarshal(v, &m); err != nil {
			return err
		}
		if m.GrantArchived || len(m.Grant) == 0 {
			return nil
		}
		source.onPath = branch[m.Issuer] || incoming[string(key)]
		if source.onPath || slices.Contains(m.ExtraIssuers, id) {
			if err := source.validateSource(cluster, m.Config.Interface.Mode, false); err != nil {
				return fmt.Errorf("%s: %w", m.Name, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return put(tx, authorities, id, a.authority)
}
