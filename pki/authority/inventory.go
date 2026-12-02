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
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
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
	ExtendedKeyUsage     []string
	Limits               *signingLimits `json:",omitempty"`
	CRLBytes, CRLEntries int
	ExternalServices     []string
	DistributionPoints   []string
	ServiceURLs          []string
	KeyState             string
	DefaultStaticPeers   []string `json:",omitempty"`
	certificateView
	ID, Parent, Cluster, Network, Number string
	From, NextUpdate                     time.Time
	Prefixes                             []string
	Deployments                          []target
	Routes, Pools                        []netip.Prefix
}
type versionView struct {
	Issuer, Serial, Fingerprint, CRL string
	From, Until                      time.Time
	RevokedAt                        *time.Time
}
type distributionPointView struct {
	Issuer, URL string
}

type memberSummary struct {
	Peer, IdentityIssuer string
	Identity             certificateView
	Memberships          []membershipSummary
}

type membershipSummary struct {
	Cluster, Issuer  string
	Grant            certificateView
	Addresses        pki.Addresses
	AdvertisedRoutes []netip.Prefix `json:",omitempty"`
}
type memberDetails struct {
	IdentityRenewal, GrantRenewal renewalPermission
	HasCSR                        bool
	ExportIssue                   string
	CRLDistributionPoints         []distributionPointView
	Identities, Grants            []versionView
	Routes                        []netip.Prefix
	VIPs                          []netip.Addr
	Settings                      deploycfg.Deployment
}
type inventory struct {
	AllowUnknownRevocation bool
	ServiceURLs            []string
	Issuers                []issuerView
	Members                []memberSummary
	Pending                []withdrawal
}

func certificateUsages(c *x509.Certificate) []string {
	var usages []string
	for _, usage := range c.ExtKeyUsage {
		usages = append(usages, usage.String())
	}
	for _, usage := range c.UnknownExtKeyUsage {
		usages = append(usages, usage.String())
	}
	return usages
}

func (v *inventory) load(store *issuerStore) error {
	tx := store.tx
	*v = inventory{Issuers: []issuerView{}, Members: []memberSummary{}, Pending: []withdrawal{}}
	v.AllowUnknownRevocation = tx.Bucket([]byte(settings)).Get([]byte("optionalCRL")) != nil
	if data := tx.Bucket([]byte(settings)).Get([]byte("serviceURLs")); data != nil {
		if err := json.Unmarshal(data, &v.ServiceURLs); err != nil {
			return err
		}
	}
	issues := map[string]string{}
	limits := map[string]*signingLimits{}
	err := tx.Bucket([]byte(authorities)).ForEach(func(k, _ []byte) error {
		id := string(k)
		if _, e := store.get(id); e != nil {
			return e
		}
		if path, e := store.path(id, nil); e != nil {
			issues[id] = e.Error()
		} else {
			bounds := chainSigningLimits(path.Chain)
			limits[id] = &bounds
		}
		return nil
	})
	if err != nil {
		return err
	}
	records := store.loaded
	describe := func(t target, name, issuer string, c *x509.Certificate, archived bool) certificateView {
		row := certificateView{
			Role: t.Kind, Name: name, SignedName: c.Subject.CommonName, Subject: c.Subject.String(),
			Serial: c.SerialNumber.String(), Fingerprint: fmt.Sprintf("%x", sha256.Sum256(c.Raw)),
			Expires: c.NotAfter, Archived: archived, State: "active",
		}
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
		if tx.Bucket([]byte(operations)).Get([]byte("lock/"+t.key())) != nil || t.Kind == "grant" && pending(tx, "identity", t.ID) {
			row.State = "pending"
		}
		row.Issue = issues[issuer]
		if row.RevokedBy != "" {
			row.Issue = fmt.Sprintf("issuer %s revoked serial %s", row.RevokedBy, row.RevokedSerial)
		}
		return row
	}
	issuerIndex := make(map[string]int, len(records))
	activeCluster := false
	for _, id := range slices.Sorted(maps.Keys(records)) {
		a, c, list := records[id], records[id].cert, records[id].list
		scope := a.effectiveScope
		row := describe(target{Kind: "ca", ID: id}, cmp.Or(a.Alias, id), a.Parent, c, a.Archived)
		row.Role = "site"
		if id == "root" {
			row.Role = "root"
		} else if slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			row.Role = "identity-ca"
		} else if a.Parent == "root" {
			row.Role = "cluster"
			activeCluster = activeCluster || issues[id] == ""
		}
		key := tx.Bucket([]byte(signers)).Get([]byte(id))
		row.CanIssue = len(key) > 0
		row.Issue = issues[id]
		if id != "root" && !row.Archived && row.State != "pending" {
			row.Actions = append(row.Actions, "retire")
		}
		i := issuerView{
			ExtendedKeyUsage: certificateUsages(c),
			Limits:           limits[id],
			certificateView:  row, ID: id, Parent: a.Parent, Network: scope.Network,
			Routes: scope.RoutedPrefixes, Pools: scope.AnycastPools, DefaultStaticPeers: a.DefaultStaticPeers,
			ExternalServices: a.ExternalServices, DistributionPoints: a.crlURLs, ServiceURLs: a.serviceURLs,
			Number: list.Number.String(), From: list.ThisUpdate, NextUpdate: list.NextUpdate,
			CRLBytes: len(list.Raw), CRLEntries: len(list.RevokedCertificateEntries),
		}
		if row.Role == "site" || row.Role == "cluster" {
			cluster, err := store.clusterOf(id)
			if err != nil {
				return err
			}
			i.Cluster = cluster
		}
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
	describeLeaf := func(t target, name, issuer string, c *x509.Certificate, archived bool, history []leafVersion) certificateView {
		result := describe(t, name, issuer, c, archived)
		result.CanIssue = v.Issuers[issuerIndex[issuer]].CanIssue
		for _, item := range history {
			result.HistoryKeys = append(result.HistoryKeys, item.Serial, fmt.Sprintf("%x", sha256.Sum256(item.DER)))
		}
		if !result.Archived && result.State != "pending" {
			result.Actions = append(result.Actions, "retire")
		}
		return result
	}
	usable := func(c certificateView) bool {
		return !c.Archived && c.Issue == "" && (c.State == "active" || c.State == "expiring")
	}
	memberIndex := make(map[string]int)
	err = tx.Bucket([]byte(identities)).ForEach(func(k, data []byte) error {
		var m nodeIdentity
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		c, err := x509.ParseCertificate(m.Node)
		if err != nil {
			return err
		}
		peer := string(k)
		row := memberSummary{Peer: peer, IdentityIssuer: m.IdentityIssuer, Identity: describeLeaf(target{Kind: "identity", ID: peer}, m.Name, m.IdentityIssuer, c, m.IdentityArchived, m.Identities)}
		if usable(row.Identity) {
			row.Identity.Actions = append(row.Identity.Actions, "renew")
			if activeCluster {
				row.Identity.Actions = append(row.Identity.Actions, "grant")
			}
		} else if row.Identity.State == "expired" && row.Identity.Issue == "" && !row.Identity.Archived {
			row.Identity.Actions = append(row.Identity.Actions, "reissue")
		}
		memberIndex[peer] = len(v.Members)
		v.Members = append(v.Members, row)
		return nil
	})
	if err != nil {
		return err
	}
	err = tx.Bucket([]byte(memberships)).ForEach(func(k, data []byte) error {
		peer, cluster, _ := strings.Cut(string(k), "/")
		index, ok := memberIndex[peer]
		if !ok {
			return fmt.Errorf("membership %q has no identity", k)
		}
		m := memberRecord{cluster: cluster}
		if err := json.Unmarshal(data, &m.membership); err != nil {
			return err
		}
		c, err := x509.ParseCertificate(m.Grant)
		if err != nil {
			return err
		}
		id, err := pki.ReadIdentity(c)
		if err != nil {
			return err
		}
		t := target{Kind: "grant", ID: peer, Cluster: cluster}
		row := membershipSummary{
			Cluster: cluster, Issuer: m.Issuer, Addresses: id.Addresses,
			Grant: describeLeaf(t, cmp.Or(m.Alias, c.Subject.CommonName), m.Issuer, c, m.GrantArchived, m.Grants),
		}
		owner := &v.Members[index]
		if usable(owner.Identity) {
			if usable(row.Grant) {
				row.AdvertisedRoutes = m.Config.Routes.Advertise
				row.Grant.Actions = append(row.Grant.Actions, "renew", "replace", "edit-deployment")
			}
			if m.GrantArchived && issues[cluster] == "" && row.Grant.State != "pending" {
				row.Grant.Actions = append(row.Grant.Actions, "readmit")
			}
		}
		if row.Grant.State == "pending" {
			owner.Identity.Actions = slices.DeleteFunc(owner.Identity.Actions, func(action string) bool { return action == "retire" })
		}
		if !row.Grant.Archived {
			seen := make(map[string]bool)
			for _, id := range []string{owner.IdentityIssuer, m.Issuer} {
				for id != "" && !seen[id] {
					seen[id] = true
					i := issuerIndex[id]
					v.Issuers[i].Deployments = append(v.Issuers[i].Deployments, t)
					id = records[id].Parent
				}
			}
		}
		owner.Memberships = append(owner.Memberships, row)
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
func (m memberRecord) details(store *issuerStore) (memberDetails, error) {
	row := memberDetails{IdentityRenewal: m.IdentityRenewal, GrantRenewal: m.GrantRenewal, HasCSR: len(m.CSR) > 0, Settings: m.Config}
	for _, role := range []string{"identity", "grant"} {
		history, err := leafVersions(m, role)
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
	plan, err := m.deploymentPlan(store)
	if err != nil {
		row.ExportIssue = err.Error()
	}
	seen := map[distributionPointView]bool{}
	for _, chain := range [][]*x509.Certificate{plan.nodeChain, plan.grant.chain} {
		for i := 0; i+1 < len(chain); i++ {
			c := chain[i]
			issuer := chain[i+1]
			id := string(store.tx.Bucket([]byte(fingerprints)).Get([]byte(pkihttp.Fingerprint(issuer.Raw))))
			points := pkihttp.DistributionPoints(c)
			if len(points) == 0 {
				points = []string{""}
			}
			for _, point := range points {
				source := distributionPointView{Issuer: id, URL: point}
				if !seen[source] {
					row.CRLDistributionPoints = append(row.CRLDistributionPoints, source)
					seen[source] = true
				}
			}
		}
	}
	return row, nil
}
