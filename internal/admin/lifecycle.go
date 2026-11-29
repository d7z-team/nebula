package admin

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
	"time"

	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/pki"

	bolt "go.etcd.io/bbolt"
)

type target struct{ Kind, ID string }

func (t target) key() string { return t.Kind + "/" + t.ID }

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

func versions(m member, kind string) ([]leafVersion, error) {
	if kind != "grant" && kind != "identity" {
		return nil, errors.New("invalid leaf role")
	}
	history, issuer, der := m.Grants, m.Issuer, m.Grant
	if kind == "identity" {
		history, issuer, der = m.Identities, "root", m.Node
	}
	if len(der) == 0 {
		return slices.Clone(history), nil
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return append(slices.Clone(history), leaf(issuer, c)), nil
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
		if pending(tx, t.Kind, t.ID) {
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
			return add(target{"ca", id}, []leafVersion{leaf(rec.Parent, c)}, id == d.ID)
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
		err = tx.Bucket([]byte(members)).ForEach(func(k, v []byte) error {
			var m member
			if e := json.Unmarshal(v, &m); e != nil {
				return e
			}
			if m.GrantArchived || len(m.Grant) == 0 || !branch[m.Issuer] {
				return nil
			}
			h, e := versions(m, "grant")
			if e != nil {
				return e
			}
			return add(target{"grant", string(k)}, h, false)
		})
		if err != nil {
			return w, err
		}
	} else {
		if d.Kind != "grant" && d.Kind != "identity" {
			return w, errors.New("invalid certificate role")
		}
		m, err := read[member](tx, members, d.ID)
		if err != nil {
			return w, err
		}
		if m.IdentityArchived || d.Kind == "grant" && (len(m.Grant) == 0 || m.GrantArchived) {
			return w, errors.New("already archived or missing")
		}
		if pending(tx, "grant", d.ID) || pending(tx, "identity", d.ID) {
			return w, errors.New("another withdrawal is pending")
		}
		for _, kind := range []string{"identity", "grant"} {
			if kind == "identity" && d.Kind != "identity" || kind == "grant" && len(m.Grant) == 0 {
				continue
			}
			history, e := versions(m, kind)
			if e != nil {
				return w, e
			}
			if e = add(target{kind, d.ID}, history, d.Change == nil); e != nil {
				return w, e
			}
			if d.Change == nil {
				continue
			}
			if e = enc.Encode(m.Config); e != nil {
				return w, e
			}
			if e = prepareGrantChange(tx, &w, m, history, d); e != nil {
				return w, e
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
func prepareGrantChange(tx *bolt.Tx, w *withdrawal, m member, history []leafVersion, d decision) error {
	in := *d.Change
	store := issuerStore{tx: tx}
	current, err := m.activeGrant(&store)
	if err != nil {
		return err
	}
	if !pki.ValidName(in.Name) || in.Issuer == "" {
		return errors.New("grant name and issuer required")
	}
	if !in.IPv4.IsValid() || !in.IPv6.IsValid() {
		return errors.New("specify both primary addresses")
	}
	for _, route := range m.Config.Routes.Accept {
		if route.Via == in.IPv4 || route.Via == in.IPv6 {
			return fmt.Errorf("update the gateway for %s before assigning %s to this node", route.Prefix, route.Via)
		}
	}
	if in.Issuer != m.Issuer {
		m.Issuer = in.Issuer
		issuers, err := m.deploymentIssuers(&store)
		if err != nil {
			return err
		}
		for _, s := range issuers {
			if err := s.validateSource(current.cluster, m.Config.Interface.Mode, false); err != nil {
				return fmt.Errorf("%s: %w", s.id, err)
			}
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
	m, err := read[member](tx, members, d.ID)
	if err != nil {
		return err
	}
	m.Grants, err = versions(m, "grant")
	if err != nil {
		return err
	}
	m.Grant, m.Issuer = nil, next.Issuer
	var csr *x509.CertificateRequest
	if in.GrantPEM == "" || in.CSR != "" {
		csr, _, err = requestKey(in, m)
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
	if d.Kind == "ca" && (d.ID == "root" || d.ID == "cluster") {
		return withdrawal{}, errors.New("only site CAs can be retired in this workspace")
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

// resumeIssuance reverses a legacy root archive for issuers only. Site and
// cluster retirements are permanent and have their own receipts.
func (store *issuerStore) resumeIssuance() error {
	root, err := store.get("root")
	if err != nil || !root.Archived {
		return err
	}
	tx := store.tx
	var archived []target
	retired := map[string]bool{}
	prefix := []byte("receipt/")
	c := tx.Bucket([]byte(operations)).Cursor()
	for k, b := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, b = c.Next() {
		var w withdrawal
		if err := json.Unmarshal(b, &w); err != nil {
			return err
		}
		if !w.Completed || w.Target.Kind != "ca" {
			continue
		}
		if w.Target.ID == "root" {
			archived = w.Affected
			continue
		}
		for _, t := range w.Affected {
			if t.Kind == "ca" {
				retired[t.ID] = true
			}
		}
	}
	if !slices.Contains(archived, target{"ca", "root"}) {
		return errors.New("root archive receipt is missing")
	}
	for _, t := range archived {
		if t.Kind != "ca" || retired[t.ID] {
			continue
		}
		a, err := read[authority](tx, authorities, t.ID)
		if err != nil {
			return err
		}
		a.Archived = false
		if err := put(tx, authorities, t.ID, a); err != nil {
			return err
		}
	}
	return nil
}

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
			if t.Kind == "ca" {
				a, err := read[authority](tx, authorities, t.ID)
				if err != nil {
					return err
				}
				a.Archived = true
				if err = put(tx, authorities, t.ID, a); err != nil {
					return err
				}
				continue
			}
			m, err := read[member](tx, members, t.ID)
			if err != nil {
				return err
			}
			switch {
			case w.Replacement != nil:
				next := w.Replacement
				history, e := versions(m, "grant")
				if e != nil {
					return e
				}
				m.Grants, m.Grant, m.Issuer = history, next.Grant, next.Issuer
				m.Config.Routes.Advertise = slices.DeleteFunc(m.Config.Routes.Advertise, func(p netip.Prefix) bool { return slices.Contains(w.RemovedRoutes, p) })
				m.Config.AnycastIPs = slices.DeleteFunc(m.Config.AnycastIPs, func(ip netip.Addr) bool { return slices.Contains(w.RemovedVIPs, ip) })
				m.Config.Forwards.MeshToHost = slices.DeleteFunc(m.Config.Forwards.MeshToHost, func(f deploycfg.Forward) bool { return slices.Contains(w.RemovedForwards, f) })
				if len(m.CSR) == 0 {
					m.CSR = next.CSR
				}
			case t.Kind == "identity":
				m.IdentityArchived = true
			default:
				if !m.GrantArchived {
					cluster, e := read[authority](tx, authorities, "cluster")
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
			if err = put(tx, members, t.ID, m); err != nil {
				return err
			}
			if t.Kind == "grant" {
				if err = holdOldAddresses(tx, t.ID, m); err != nil {
					return err
				}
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

func holdOldAddresses(tx *bolt.Tx, peer string, m member) error {
	h, err := versions(m, "grant")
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
		if ip == active.IPv4 || ip == active.IPv6 || string(owners.Get(ip.AsSlice())) != peer {
			continue
		}
		data, err := until.MarshalText()
		if err != nil {
			return err
		}
		if err := reservations.Put(ip.AsSlice(), data); err != nil {
			return err
		}
	}
	return nil
}

func acceptCRL(tx *bolt.Tx, id string, data []byte) error {
	a, err := read[authority](tx, authorities, id)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(a.Cert)
	if err != nil {
		return err
	}
	list, err := pki.ParseFullCRL(data, cert)
	if err != nil {
		return err
	}
	now := time.Now()
	if list.ThisUpdate.After(now) || !now.Before(list.NextUpdate) {
		return errors.New("CRL outside update window")
	}
	prev, err := x509.ParseRevocationList(a.CRL)
	if err != nil {
		return err
	}
	revoked := revocationTimes(list)
	if !bytes.Equal(prev.Raw, list.Raw) {
		if list.Number.Cmp(prev.Number) <= 0 || list.ThisUpdate.Before(prev.ThisUpdate) {
			return errors.New("CRL rollback or conflicting number")
		}
		for _, e := range prev.RevokedCertificateEntries {
			if _, found := revoked[e.SerialNumber.String()]; !found {
				return errors.New("workspace CRL must retain recorded withdrawals")
			}
		}
		a.CRL = list.Raw
		if err = put(tx, authorities, id, a); err != nil {
			return err
		}
	}
	waiting, err := pendingDecisions(tx)
	if err != nil {
		return err
	}
	for _, w := range waiting {
		if len(w.External[id]) == 0 {
			continue
		}
		missing := slices.DeleteFunc(w.External[id], func(s string) bool {
			_, found := revoked[s]
			return found
		})
		if len(missing) == 0 {
			delete(w.External, id)
			w.Signed[id] = list.Number.String()
		} else {
			w.External[id] = missing
		}
		if err = applyWithdrawal(tx, &w); err != nil {
			return err
		}
	}
	return nil
}
