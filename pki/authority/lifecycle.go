package authority

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/pki"

	bolt "go.etcd.io/bbolt"
)

type target struct {
	Kind, ID string
	Cluster  string `json:",omitempty"`
}

func (t target) key() string {
	if t.Kind == "grant" {
		return "grant/" + membershipKey(t.ID, t.Cluster)
	}
	return t.Kind + "/" + t.ID
}

type decision struct {
	target
	Token  string
	Change *memberInput
}
type grantReplacement struct {
	Issuer     string
	Grant, CSR []byte
}

type withdrawal struct {
	Target          target
	Token           string
	Affected        []target
	Versions        map[string][]string
	External        map[string][]string
	Signed          map[string]string
	Completed       bool
	RemovedRoutes   []netip.Prefix
	RemovedVIPs     []netip.Addr
	RemovedForwards []deploycfg.Forward
	Replacement     *grantReplacement `json:",omitempty"`
}

func pending(tx *bolt.Tx, kind, id string) bool {
	return tx.Bucket([]byte(operations)).Get([]byte("lock/"+kind+"/"+id)) != nil
}

func pendingDecisions(tx *bolt.Tx) ([]withdrawal, error) {
	var result []withdrawal
	prefix := []byte("pending/")
	c := tx.Bucket([]byte(operations)).Cursor()
	for k, b := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, b = c.Next() {
		var w withdrawal
		if err := json.Unmarshal(b, &w); err != nil {
			return nil, err
		}
		result = append(result, w)
	}
	return result, nil
}

func leafVersions(m memberRecord, kind string) ([]leafVersion, error) {
	if kind != "grant" && kind != "identity" {
		return nil, errors.New("invalid leaf role")
	}
	history, issuer, der := m.Grants, m.Issuer, m.Grant
	if kind == "identity" {
		history, issuer, der = m.Identities, m.IdentityIssuer, m.Node
	}
	if len(der) == 0 {
		return slices.Clone(history), nil
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return append(slices.Clone(history), recordLeafVersion(issuer, c)), nil
}

func planChange(tx *bolt.Tx, d decision) (withdrawal, error) {
	w := withdrawal{Target: d.target, Versions: map[string][]string{}, External: map[string][]string{}, Signed: map[string]string{}}
	if d.Change != nil && d.Kind != "grant" {
		return w, errors.New("only grants can be replaced")
	}
	// Include current object versions in the confirmation even if all are already expired.
	fingerprint := sha256.New()
	enc := json.NewEncoder(fingerprint)
	if err := enc.Encode(struct {
		Target target
		Change *memberInput
	}{d.target, d.Change}); err != nil {
		return w, err
	}
	add := func(t target, history []leafVersion, withdraw bool) error {
		w.Affected = append(w.Affected, t)
		if tx.Bucket([]byte(operations)).Get([]byte("lock/"+t.key())) != nil {
			return errors.New("another withdrawal is pending")
		}
		for _, v := range history {
			if err := enc.Encode([]string{t.key(), v.Issuer, v.Serial}); err != nil {
				return err
			}
			if withdraw && time.Now().Before(v.Until) {
				w.Versions[v.Issuer] = append(w.Versions[v.Issuer], v.Serial)
			}
		}
		return nil
	}
	if d.Kind == "ca" {
		a, err := read[authority](tx, authorities, d.ID)
		if err != nil {
			return w, err
		}
		if a.Archived {
			return w, errors.New("already archived")
		}
		branch, err := issuerBranch(tx, d.ID)
		if err != nil {
			return w, err
		}
		b := tx.Bucket([]byte(authorities))
		if err = b.ForEach(func(k, v []byte) error {
			id := string(k)
			if !branch[id] {
				return nil
			}
			var rec authority
			if e := json.Unmarshal(v, &rec); e != nil {
				return e
			}
			if rec.Archived {
				return nil
			}
			c, e := x509.ParseCertificate(rec.Cert)
			if e != nil {
				return e
			}
			return add(target{Kind: "ca", ID: id}, []leafVersion{recordLeafVersion(rec.Parent, c)}, id == d.ID)
		}); err != nil {
			return w, err
		}
		retiredPeers := make(map[string]bool)
		if err := tx.Bucket([]byte(identities)).ForEach(func(k, data []byte) error {
			var m memberRecord
			if err := json.Unmarshal(data, &m.nodeIdentity); err != nil {
				return err
			}
			if m.IdentityArchived || !branch[m.IdentityIssuer] {
				return nil
			}
			versions, err := leafVersions(m, "identity")
			if err != nil {
				return err
			}
			retiredPeers[string(k)] = true
			return add(target{Kind: "identity", ID: string(k)}, versions, false)
		}); err != nil {
			return w, err
		}
		waiting, e := pendingDecisions(tx)
		if e != nil {
			return w, e
		}
		for _, op := range waiting {
			if op.Replacement != nil && branch[op.Replacement.Issuer] {
				return w, errors.New("issuer has a pending grant handoff")
			}
		}
		err = tx.Bucket([]byte(memberships)).ForEach(func(k, v []byte) error {
			var m memberRecord
			if e := json.Unmarshal(v, &m.membership); e != nil {
				return e
			}
			peer, cluster, _ := strings.Cut(string(k), "/")
			if m.GrantArchived || len(m.Grant) == 0 || !branch[m.Issuer] && !retiredPeers[peer] {
				return nil
			}
			h, e := leafVersions(m, "grant")
			if e != nil {
				return e
			}
			return add(target{Kind: "grant", ID: peer, Cluster: cluster}, h, retiredPeers[peer])
		})
		if err != nil {
			return w, err
		}
	} else {
		if d.Kind != "grant" && d.Kind != "identity" {
			return w, errors.New("invalid certificate role")
		}
		m, err := readMember(tx, d.ID, d.Cluster)
		if err != nil {
			return w, err
		}
		if m.IdentityArchived || d.Kind == "grant" && (m.GrantArchived || len(m.Grant) == 0) {
			return w, errors.New("already archived or missing")
		}
		if pending(tx, "identity", d.ID) {
			return w, errors.New("identity withdrawal is pending")
		}
		history, err := leafVersions(m, d.Kind)
		if err != nil {
			return w, err
		}
		if err = add(d.target, history, d.Change == nil); err != nil {
			return w, err
		}
		if d.Kind == "identity" {
			c := tx.Bucket([]byte(memberships)).Cursor()
			prefix := []byte(d.ID + "/")
			for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
				var m memberRecord
				if err = json.Unmarshal(v, &m.membership); err != nil {
					return w, err
				}
				if m.GrantArchived {
					continue
				}
				history, e := leafVersions(m, "grant")
				if e != nil {
					return w, e
				}
				if e = add(target{Kind: "grant", ID: d.ID, Cluster: string(k[len(prefix):])}, history, true); e != nil {
					return w, e
				}
			}
		}
		if d.Change != nil {
			if err = enc.Encode(m.Config); err != nil {
				return w, err
			}
			if err = prepareGrantChange(tx, &w, m, history, d); err != nil {
				return w, err
			}
		}
	}
	store := issuerStore{tx: tx}
	for issuer, serials := range w.Versions {
		slices.Sort(serials)
		w.Versions[issuer] = slices.Compact(serials)
		if tx.Bucket([]byte(signers)).Get([]byte(issuer)) == nil {
			a, e := store.get(issuer)
			if e != nil {
				return w, e
			}
			for _, s := range w.Versions[issuer] {
				if _, found := a.revokedAt[s]; !found {
					w.External[issuer] = append(w.External[issuer], s)
				}
			}
		}
	}
	if err := enc.Encode(w.Affected); err != nil {
		return w, err
	}
	if err := enc.Encode(w.Versions); err != nil {
		return w, err
	}
	if err := enc.Encode(w.External); err != nil {
		return w, err
	}
	w.Token = fmt.Sprintf("%x", fingerprint.Sum(nil))
	return w, nil
}

// prepareGrantChange compares every unexpired version with the requested permissions.
func prepareGrantChange(tx *bolt.Tx, w *withdrawal, m memberRecord, history []leafVersion, d decision) error {
	in := *d.Change
	store := issuerStore{tx: tx}
	if _, err := m.activeGrant(&store); err != nil {
		return err
	}
	if !pki.ValidName(in.Name) || in.Issuer == "" || in.Issuer == "root" {
		return errors.New("grant name and cluster or site issuer required")
	}
	if in.Issuer != m.Issuer {
		cluster, err := store.clusterOf(in.Issuer)
		if err != nil {
			return err
		}
		if cluster != m.cluster {
			return errors.New("replacement issuer belongs to another cluster")
		}
		if _, err := store.path(in.Issuer, nil); err != nil {
			return err
		}
	}
	if !in.IPv4.IsValid() || !in.IPv6.IsValid() {
		return errors.New("specify both primary addresses")
	}
	for _, route := range m.Config.Routes.Accept {
		if route.Via == in.IPv4 || route.Via == in.IPv6 {
			return fmt.Errorf("update the gateway for %s before assigning %s to this node", route.Prefix, route.Via)
		}
	}
	policy, err := m.Config.PathPolicy.Parse()
	if err != nil {
		return fmt.Errorf("path_policy: %w", err)
	}
	for _, ip := range []netip.Addr{in.IPv4, in.IPv6} {
		if _, ok := policy.Peers[ip]; ok {
			return fmt.Errorf("remove the connection rule for %s before assigning it to this node", ip)
		}
	}
	// Preview the approved scope without consuming a serial or requesting an external signature.
	scope := pki.Scope{RoutedPrefixes: in.Routes, AnycastIPs: in.VIPs}
	for _, p := range m.Config.Routes.Advertise {
		if !scope.AllowsRoute(p) {
			w.RemovedRoutes = append(w.RemovedRoutes, p)
		}
	}
	for _, ip := range m.Config.AnycastIPs {
		if !slices.Contains(in.VIPs, ip) {
			w.RemovedVIPs = append(w.RemovedVIPs, ip)
		}
	}
	// A port-only listener follows the primary addresses across a grant change.
	for _, rule := range m.Config.Forwards.MeshToHost {
		ap, err := netip.ParseAddrPort(rule.Listen)
		if err == nil && ap.Addr() != in.IPv4 && ap.Addr() != in.IPv6 &&
			!slices.Contains(in.VIPs, ap.Addr()) {
			w.RemovedForwards = append(w.RemovedForwards, rule)
		}
	}
	for _, v := range history {
		if !time.Now().Before(v.Until) {
			continue
		}
		c, e := x509.ParseCertificate(v.DER)
		if e != nil {
			return e
		}
		id, e := pki.ReadIdentity(c)
		if e != nil {
			return e
		}
		if v.Issuer != in.Issuer || c.Subject.CommonName != in.Name || id.IPv4 != in.IPv4 || id.IPv6 != in.IPv6 || slices.ContainsFunc(id.RoutedPrefixes, func(p netip.Prefix) bool { return !scope.AllowsRoute(p) }) || slices.ContainsFunc(id.AnycastIPs, func(ip netip.Addr) bool { return !slices.Contains(in.VIPs, ip) }) {
			w.Versions[v.Issuer] = append(w.Versions[v.Issuer], v.Serial)
		}
	}
	w.Replacement = &grantReplacement{Issuer: in.Issuer}
	return nil
}

// issueReviewedGrant runs only after the reviewed scope has been confirmed under the write lock.
func (store *issuerStore) issueReviewedGrant(next *grantReplacement, d decision) error {
	tx := store.tx
	in := *d.Change
	m, err := readMember(tx, d.ID, d.Cluster)
	if err != nil {
		return err
	}
	m.Grants, err = leafVersions(m, "grant")
	if err != nil {
		return err
	}
	m.Grant, m.Issuer = nil, next.Issuer
	var csr *x509.CertificateRequest
	if in.GrantPEM == "" || in.CSR != "" {
		csr, _, err = enrollmentCSR(in, m)
		if err != nil {
			return err
		}
		if len(m.CSR) == 0 {
			next.CSR = csr.Raw
		}
	}
	var peer pki.PeerID
	if err = peer.UnmarshalText([]byte(d.ID)); err != nil {
		return err
	}
	if err = m.issueGrant(store, in, csr, peer); err != nil {
		return err
	}
	c, e := x509.ParseCertificate(m.Grant)
	if e != nil {
		return e
	}
	id, e := pki.ReadIdentity(c)
	if e != nil {
		return e
	}
	if c.Subject.CommonName != in.Name || id.IPv4 != in.IPv4 || id.IPv6 != in.IPv6 || !slices.Equal(id.RoutedPrefixes, in.Routes) || !slices.Equal(id.AnycastIPs, in.VIPs) {
		return errors.New("issued grant differs from reviewed permissions")
	}
	next.Grant = m.Grant
	return nil
}

func (store *issuerStore) decide(d decision) (withdrawal, error) {
	tx := store.tx
	if d.Kind == "ca" && d.ID == "root" {
		return withdrawal{}, errors.New("root is the workspace trust anchor")
	}
	if (d.Kind == "grant") != (d.Cluster != "") {
		return withdrawal{}, errors.New("only grant decisions select a cluster")
	}
	if d.Token != "" {
		if prior, e := read[withdrawal](tx, operations, "receipt/"+d.Token); e == nil && prior.Target == d.target {
			return prior, nil
		}
	}
	w, err := planChange(tx, d)
	if err != nil {
		return w, err
	}
	if d.Token == "" {
		return w, nil
	}
	if w.Token != d.Token {
		return w, errChanged
	}
	if w.Replacement != nil {
		if err = store.issueReviewedGrant(w.Replacement, d); err != nil {
			return w, err
		}
	}
	for _, issuer := range slices.Sorted(maps.Keys(w.Versions)) {
		serials := w.Versions[issuer]
		if len(w.External[issuer]) > 0 || tx.Bucket([]byte(signers)).Get([]byte(issuer)) == nil {
			continue
		}
		number, err := store.publishCRL(issuer, nil, serials...)
		if err != nil {
			return w, err
		}
		w.Signed[issuer] = number
	}
	err = applyWithdrawal(tx, &w)
	return w, err
}

var errChanged = errors.New("certificate scope changed; review the new preview")

func applyWithdrawal(tx *bolt.Tx, w *withdrawal) error {
	if len(w.External) > 0 {
		for _, t := range w.Affected {
			if e := tx.Bucket([]byte(operations)).Put([]byte("lock/"+t.key()), []byte(w.Token)); e != nil {
				return e
			}
		}
		if err := put(tx, operations, "pending/"+w.Target.key(), w); err != nil {
			return err
		}
	} else {
		for _, t := range w.Affected {
			if err := tx.Bucket([]byte(operations)).Delete([]byte("lock/" + t.key())); err != nil {
				return err
			}
			switch t.Kind {
			case "ca":
				a, err := read[authority](tx, authorities, t.ID)
				if err != nil {
					return err
				}
				a.Archived = true
				if err = put(tx, authorities, t.ID, a); err != nil {
					return err
				}
				continue
			case "identity":
				identity, err := read[nodeIdentity](tx, identities, t.ID)
				if err != nil {
					return err
				}
				identity.IdentityArchived = true
				identity.IdentityRenewal = renewalPermission{}
				if err := put(tx, identities, t.ID, identity); err != nil {
					return err
				}
				continue
			}
			m, err := readMember(tx, t.ID, t.Cluster)
			if err != nil {
				return err
			}
			m.GrantRenewal = renewalPermission{}
			if next := w.Replacement; next != nil {
				history, e := leafVersions(m, "grant")
				if e != nil {
					return e
				}
				m.Grants, m.Grant, m.Issuer = history, next.Grant, next.Issuer
				m.Config.Routes.Advertise = slices.DeleteFunc(m.Config.Routes.Advertise, func(p netip.Prefix) bool { return slices.Contains(w.RemovedRoutes, p) })
				m.Config.AnycastIPs = slices.DeleteFunc(m.Config.AnycastIPs, func(ip netip.Addr) bool { return slices.Contains(w.RemovedVIPs, ip) })
				m.Config.Forwards.MeshToHost = slices.DeleteFunc(m.Config.Forwards.MeshToHost, func(f deploycfg.Forward) bool { return slices.Contains(w.RemovedForwards, f) })
				if len(m.CSR) == 0 && len(next.CSR) > 0 {
					m.CSR = next.CSR
					if err := put(tx, identities, t.ID, m.nodeIdentity); err != nil {
						return err
					}
				}
			} else {
				if !m.GrantArchived {
					cluster, e := read[authority](tx, authorities, t.Cluster)
					if e != nil {
						return e
					}
					// Freeze the effective entries. Even a damaged deployment
					// must remain withdrawable with its recorded settings.
					m.Config.StaticPeers = slices.Concat(m.Config.StaticPeers, cluster.DefaultStaticPeers)
					if peers, err := staticPeerURLs(pki.Cluster{}, m.Config.StaticPeers); err == nil {
						m.Config.StaticPeers = peers
					}
				}
				m.GrantArchived = true
			}
			if err := m.saveMembership(tx, t.ID); err != nil {
				return err
			}
			if err := reserveWithdrawnAddresses(tx, t.ID, m); err != nil {
				return err
			}
		}
		w.Completed = true
		if err := tx.Bucket([]byte(operations)).Delete([]byte("pending/" + w.Target.key())); err != nil {
			return err
		}
	}
	receipt := *w
	receipt.Replacement = nil
	return put(tx, operations, "receipt/"+w.Token, receipt)
}

func reserveWithdrawnAddresses(tx *bolt.Tx, peer string, m memberRecord) error {
	h, err := leafVersions(m, "grant")
	if err != nil {
		return err
	}
	ends := map[netip.Addr]time.Time{}
	var active pki.Addresses
	for i, v := range h {
		c, e := x509.ParseCertificate(v.DER)
		if e != nil {
			return e
		}
		id, e := pki.ReadIdentity(c)
		if e != nil {
			return e
		}
		if !m.GrantArchived && i == len(h)-1 {
			active = id.Addresses
		}
		for _, ip := range []netip.Addr{id.IPv4, id.IPv6} {
			if ends[ip].Before(v.Until) {
				ends[ip] = v.Until
			}
		}
	}
	owners := tx.Bucket([]byte(allocations))
	reservations := tx.Bucket([]byte(holds))
	for ip, until := range ends {
		key := addressKey(m.cluster, ip)
		if ip == active.IPv4 || ip == active.IPv6 || string(owners.Get(key)) != peer {
			continue
		}
		data, err := until.MarshalText()
		if err != nil {
			return err
		}
		if err := reservations.Put(key, data); err != nil {
			return err
		}
	}
	return nil
}
