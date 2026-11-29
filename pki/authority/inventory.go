package authority

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/pki"
)

type certificateView struct {
	Role, Name, State, Issue, Subject, Serial, Fingerprint string
	Expires                                                time.Time
	HistoryKeys                                            []string `json:",omitempty"`
	Actions                                                []string
	SignedName, RevokedBy, RevokedSerial, RevokedCRL       string
	Archived, CanIssue                                     bool
}
type issuerView struct {
	SyncCRL              bool
	RenewalURL, KeyState string
	DefaultStaticPeers   []string `json:",omitempty"`
	certificateView
	ID, Parent, Network, Number, URL, Via string
	From, NextUpdate                      time.Time
	Prefixes, Deployments                 []string
	Routes, Pools                         []netip.Prefix
}
type versionView struct {
	Issuer, Serial, Fingerprint, CRL string
	From, Until                      time.Time
	RevokedAt                        *time.Time
}
type sourceView struct {
	ID, URL, Via string
	OnPath       bool
}

type memberSummary struct {
	Name, Peer, Issuer string
	Identity           certificateView
	Grant              *certificateView
	Addresses          pki.Addresses
	AdvertisedRoutes   []netip.Prefix `json:",omitempty"`
}
type memberDetails struct {
	IdentityRenewal, GrantRenewal renewalPermission
	HasCSR                        bool
	ExportIssue                   string
	CRLs                          []sourceView
	Identities, Grants            []versionView
	Routes                        []netip.Prefix
	VIPs                          []netip.Addr
	Settings                      deploycfg.Deployment
	ExtraIssuers                  []string
}
type inventory struct {
	Issuers []issuerView
	Members []memberSummary
	Pending []withdrawal
}

func (v *inventory) load(store *issuerStore) error {
	tx := store.tx
	*v = inventory{Issuers: []issuerView{}, Members: []memberSummary{}, Pending: []withdrawal{}}
	issues := map[string]string{}
	err := tx.Bucket([]byte(authorities)).ForEach(func(k, _ []byte) error {
		id := string(k)
		if _, e := store.get(id); e != nil {
			return e
		}
		if _, e := store.path(id, nil); e != nil {
			issues[id] = e.Error()
		}
		return nil
	})
	if err != nil {
		return err
	}
	records := store.loaded
	describe := func(role, name, id, issuer string, c *x509.Certificate, archived bool) certificateView {
		row := certificateView{Role: role, Name: name, SignedName: c.Subject.CommonName, Subject: c.Subject.String(), Serial: c.SerialNumber.String(), Fingerprint: fmt.Sprintf("%x", sha256.Sum256(c.Raw)), Expires: c.NotAfter, Archived: archived, State: "active"}
		child := c
		for parent := issuer; parent != ""; parent = records[parent].Parent {
			if _, ok := records[parent].revokedAt[child.SerialNumber.String()]; ok {
				row.RevokedBy = parent
				row.RevokedSerial = child.SerialNumber.String()
				row.RevokedCRL = records[parent].list.Number.String()
				if child == c {
					row.State = "revoked"
				} else {
					row.State = "ancestor-revoked"
				}
				break
			}
			if records[parent].Archived {
				row.Archived = true
			}
			if pending(tx, "ca", parent) {
				row.State = "pending"
			}
			child = records[parent].cert
		}
		if row.State == "active" {
			switch {
			case row.Archived:
				row.State = "archived"
			case time.Now().After(c.NotAfter):
				row.State = "expired"
			case time.Until(c.NotAfter) <= 30*24*time.Hour:
				row.State = "expiring"
			}
		}
		if pending(tx, role, id) || role == "grant" && pending(tx, "identity", id) {
			row.State = "pending"
		}
		row.Issue = issues[issuer]
		if row.RevokedBy != "" {
			row.Issue = fmt.Sprintf("issuer %s revoked serial %s", row.RevokedBy, row.RevokedSerial)
		}
		return row
	}
	issuerIndex := make(map[string]int, len(records))
	for _, id := range slices.Sorted(maps.Keys(records)) {
		a, c, list := records[id], records[id].cert, records[id].list
		scope, _, e := pki.CertificateScope(c)
		if e != nil {
			return e
		}
		row := describe("ca", cmp.Or(a.Alias, id), id, a.Parent, c, a.Archived)
		row.Role = "site"
		if id == "root" || id == "cluster" {
			row.Role = id
		}
		key := tx.Bucket([]byte(signers)).Get([]byte(id))
		row.CanIssue = len(key) > 0
		row.Issue = issues[id]
		if row.Role == "site" && !row.Archived && row.State != "pending" {
			row.Actions = append(row.Actions, "retire")
		}
		i := issuerView{SyncCRL: a.SyncCRL, RenewalURL: a.RenewalURL, certificateView: row, DefaultStaticPeers: a.DefaultStaticPeers, ID: id, Parent: a.Parent, Network: scope.Network, Routes: scope.RoutedPrefixes, Pools: scope.AnycastPools, Number: list.Number.String(), From: list.ThisUpdate, NextUpdate: list.NextUpdate, URL: a.URL, Via: a.Via}
		i.KeyState = "ready"
		if !row.CanIssue {
			i.KeyState = "external"
		} else if isEncryptedKey(key) {
			if _, ok := store.unlocked.Load(id); !ok {
				i.KeyState = "locked"
			}
		}
		for _, r := range c.PermittedIPRanges {
			i.Prefixes = append(i.Prefixes, r.String())
		}
		issuerIndex[id] = len(v.Issuers)
		v.Issuers = append(v.Issuers, i)
	}
	err = tx.Bucket([]byte(members)).ForEach(func(k, data []byte) error {
		var m member
		if e := json.Unmarshal(data, &m); e != nil {
			return e
		}
		id := string(k)
		row := memberSummary{Name: m.Name, Peer: id, Issuer: m.Issuer}
		for _, role := range []string{"identity", "grant"} {
			der, issuer, archived, history := m.Node, "root", m.IdentityArchived, m.Identities
			if role == "grant" {
				der, issuer, archived, history = m.Grant, m.Issuer, m.GrantArchived, m.Grants
			}
			if len(der) == 0 {
				continue
			}
			c, e := x509.ParseCertificate(der)
			if e != nil {
				return e
			}
			credential := describe(role, m.Name, id, issuer, c, archived)
			credential.CanIssue = v.Issuers[issuerIndex[issuer]].CanIssue
			for _, v := range history {
				credential.HistoryKeys = append(credential.HistoryKeys, v.Serial, fmt.Sprintf("%x", sha256.Sum256(v.DER)))
			}
			if role == "identity" {
				row.Identity = credential
				continue
			}
			row.Grant = &credential
			ident, e := pki.ReadIdentity(c)
			if e != nil {
				return e
			}
			row.Addresses = ident.Addresses
			if !credential.Archived {
				sources, e := m.deploymentIssuers(store)
				if e != nil {
					return e
				}
				for _, src := range sources {
					i := issuerIndex[src.id]
					v.Issuers[i].Deployments = append(v.Issuers[i].Deployments, id)
				}
			}
		}
		for _, c := range []*certificateView{&row.Identity, row.Grant} {
			if c == nil {
				continue
			}
			if !c.Archived && c.State != "pending" && !pending(tx, "grant", id) {
				c.Actions = append(c.Actions, "retire")
			}
			if c.Role == "identity" && c.State == "expired" && c.Issue == "" && !c.Archived {
				c.Actions = append(c.Actions, "reissue")
			}
			if c.Archived || c.Issue != "" || c.State != "active" && c.State != "expiring" {
				continue
			}
			if c.Role == "grant" {
				if row.Identity.Archived || row.Identity.Issue != "" || row.Identity.State != "active" && row.Identity.State != "expiring" {
					continue
				}
				row.AdvertisedRoutes = m.Config.Routes.Advertise
				c.Actions = append(c.Actions, "edit-deployment")
			}
			c.Actions = append(c.Actions, "renew")
			if c.Role == "grant" {
				c.Actions = append(c.Actions, "replace")
			} else if idx, ok := issuerIndex["cluster"]; ok && v.Issuers[idx].Issue == "" && !pending(tx, "grant", id) {
				if row.Grant == nil {
					c.Actions = append(c.Actions, "grant")
				} else if m.GrantArchived {
					c.Actions = append(c.Actions, "readmit")
				}
			}
		}
		v.Members = append(v.Members, row)
		return nil
	})
	if err != nil {
		return err
	}
	waiting, err := pendingDecisions(tx)
	if err != nil {
		return err
	}
	for _, w := range waiting {
		w.Replacement = nil
		v.Pending = append(v.Pending, w)
	}
	return nil
}

// details loads the selected member's history and verifies the export against the current transaction.
func (m member) details(store *issuerStore) (memberDetails, error) {
	row := memberDetails{IdentityRenewal: m.IdentityRenewal, GrantRenewal: m.GrantRenewal, HasCSR: len(m.CSR) > 0, Settings: m.Config, ExtraIssuers: m.ExtraIssuers}
	for _, role := range []string{"identity", "grant"} {
		history, err := versions(m, role)
		if err != nil {
			return row, err
		}
		for _, r := range history {
			v := versionView{Issuer: r.Issuer, Serial: r.Serial, From: r.From, Until: r.Until, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(r.DER))}
			a, err := store.get(r.Issuer)
			if err != nil {
				return row, err
			}
			if revoked, ok := a.revokedAt[r.Serial]; ok {
				v.RevokedAt = &revoked
				v.CRL = a.list.Number.String()
			}
			if role == "grant" {
				row.Grants = append(row.Grants, v)
			} else {
				row.Identities = append(row.Identities, v)
			}
		}
	}
	if len(m.Grant) == 0 {
		row.ExportIssue = "cluster grant required"
		return row, nil
	}
	grant, err := x509.ParseCertificate(m.Grant)
	if err != nil {
		return row, err
	}
	id, err := pki.ReadIdentity(grant)
	if err != nil {
		return row, err
	}
	row.Routes, row.VIPs = id.RoutedPrefixes, id.AnycastIPs
	plan, err := m.deploymentPlan(store, true)
	if err != nil {
		row.ExportIssue = err.Error()
	}
	for _, src := range plan.issuers {
		if src.onPath && src.URL == "" {
			continue
		}
		row.CRLs = append(row.CRLs, sourceView{ID: src.id, OnPath: src.onPath, URL: src.URL, Via: src.Via})
	}
	return row, nil
}
