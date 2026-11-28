package admin

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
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
	sources  []deploymentSource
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
	plan.sources, err = m.crlSources(store)
	if err != nil {
		return plan, err
	}
	id, cluster, err := m.activeGrant(store)
	if err != nil {
		return plan, err
	}
	defaults, err := store.get("cluster")
	if err != nil {
		return plan, err
	}
	plan.settings.StaticPeers, err = staticPeerURLs(cluster, slices.Concat(m.Config.StaticPeers, defaults.DefaultStaticPeers))
	if err != nil {
		return plan, err
	}
	if err := plan.settings.Validate(cluster, id); err != nil {
		return plan, err
	}
	for _, s := range plan.sources {
		if s.URL == "" {
			if exporting {
				return plan, fmt.Errorf("%s: configure the CRL download URL", s.id)
			}
			continue
		}
		if s.onPath && s.Via == "mesh" {
			return plan, fmt.Errorf("%s: the local certificate chain requires a host CRL URL", s.id)
		}
		if err := s.subscription().Validate(cluster, plan.settings.Interface.Mode); err != nil {
			return plan, fmt.Errorf("%s: %w", s.id, err)
		}
	}
	return plan, nil
}

type deploymentSource struct {
	*parsedAuthority
	id     string
	onPath bool
}

func (s deploymentSource) subscription() deploycfg.CRLSource {
	spec := deploycfg.CRLSource{Issuer: fmt.Sprintf("%x", sha256.Sum256(s.Cert)), URL: s.URL, Via: s.Via, MinNumber: s.list.Number.String()}
	if spec.Via == "host" {
		spec.Via = ""
	}
	if !s.onPath {
		spec.IssuerFile = "pki/ca-" + s.id + ".pem"
	}
	return spec
}

func (m member) crlSources(store *issuerStore) ([]deploymentSource, error) {
	var sources []deploymentSource
	seen := make(map[string]bool)
	for i, first := range append([]string{m.Issuer}, m.ExtraIssuers...) {
		for id := first; !seen[id]; {
			a, e := store.get(id)
			if e != nil {
				return nil, e
			}
			sources = append(sources, deploymentSource{a, id, i == 0})
			seen[id] = true
			if i != 0 || a.Parent == "" {
				break
			}
			id = a.Parent
		}
	}
	return sources, nil
}

func certificatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func grantPEM(leaf []byte, sources []deploymentSource) []byte {
	out := certificatePEM(leaf)
	for _, src := range sources {
		if src.onPath && src.Parent != "" {
			out = append(out, certificatePEM(src.Cert)...)
		}
	}
	return out
}

func bundle(store *issuerStore, m member, key []byte) ([]byte, error) {
	plan, err := m.deploymentPlan(store, true)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{"pki/node.pem": certificatePEM(m.Node), "pki/grant.pem": grantPEM(m.Grant, plan.sources)}
	if len(key) > 0 {
		files["pki/node.key"] = key
	}
	cfg := deploycfg.File{Deployment: plan.settings}
	for _, src := range plan.sources {
		spec := src.subscription()
		if src.id == "root" {
			files["pki/root.pem"] = certificatePEM(src.Cert)
		} else if !src.onPath {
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

func setCRLSource(tx *bolt.Tx, id string, src deploycfg.CRLSource) error {
	store := issuerStore{tx: tx}
	a, err := read[authority](tx, authorities, id)
	if err != nil {
		return err
	}

	var cluster pki.Cluster
	if src.Via == "mesh" {
		rec, err := store.get("cluster")
		if err != nil {
			return err
		}
		cluster, err = pki.ReadClusterCA(rec.cert)
		if err != nil {
			return err
		}
	}
	if src.URL != "" || src.Via != "" {
		if err := src.Validate(cluster, deploycfg.DefaultMode); err != nil {
			return err
		}
	}
	if src.Via == "mesh" {
		if id == "root" || id == "cluster" {
			return errors.New("local certificate chain requires a host CRL URL")
		}
		check := func(m member) error {
			if m.GrantArchived || len(m.Grant) == 0 {
				return nil
			}
			sources, err := m.crlSources(&store)
			if err != nil {
				return err
			}
			for _, s := range sources {
				if s.id != id {
					continue
				}
				if s.onPath {
					return fmt.Errorf("%s: local certificate chain requires a host CRL URL", m.Name)
				}
				if m.Config.Interface.Mode == "none" {
					return fmt.Errorf("%s requires an IP interface for this subscription", m.Name)
				}
			}
			return nil
		}
		if err = tx.Bucket([]byte(members)).ForEach(func(_, v []byte) error {
			var m member
			if e := json.Unmarshal(v, &m); e != nil {
				return e
			}
			return check(m)
		}); err != nil {
			return err
		}
		waiting, e := pendingDecisions(tx)
		if e != nil {
			return e
		}
		for _, op := range waiting {
			if op.Replacement != nil {
				m, err := read[member](tx, members, op.Target.ID)
				if err != nil {
					return err
				}
				m.Issuer = op.Replacement.Issuer
				if e = check(m); e != nil {
					return e
				}
			}
		}
	}
	a.URL, a.Via = src.URL, src.Via
	return put(tx, authorities, id, a)
}
