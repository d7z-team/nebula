package authority

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/pki"

	bolt "go.etcd.io/bbolt"
)

type leafVersion struct {
	Issuer, Serial  string
	From, Until     time.Time
	DER             []byte
	OnlineSuccessor bool `json:",omitempty"`
}

func recordLeafVersion(issuer string, c *x509.Certificate) leafVersion {
	return leafVersion{Issuer: issuer, Serial: c.SerialNumber.String(), From: c.NotBefore, Until: c.NotAfter, DER: c.Raw}
}

type renewalPermission struct {
	Enabled bool
	Until   *time.Time `json:",omitempty"`
}

type nodeIdentity struct {
	IdentityIssuer   string
	IdentityRenewal  renewalPermission
	Name             string
	Node, CSR        []byte
	Identities       []leafVersion
	IdentityArchived bool
}

type membership struct {
	GrantRenewal  renewalPermission
	Issuer, Alias string
	Grant         []byte
	Grants        []leafVersion
	GrantArchived bool
	Config        deploycfg.Deployment
}

// memberRecord joins the shared identity and one selected membership within a transaction.
type memberRecord struct {
	nodeIdentity
	membership
	cluster string
}

func membershipKey(peer, cluster string) string { return peer + "/" + cluster }

func readMember(tx *bolt.Tx, peer, cluster string) (memberRecord, error) {
	identity, err := read[nodeIdentity](tx, identities, peer)
	m := memberRecord{nodeIdentity: identity, cluster: cluster}
	if err == nil && cluster != "" {
		m.membership, err = read[membership](tx, memberships, membershipKey(peer, cluster))
	}
	return m, err
}

func (m memberRecord) saveMembership(tx *bolt.Tx, peer string) error {
	return put(tx, memberships, membershipKey(peer, m.cluster), m.membership)
}

type memberInput struct {
	IdentityRenewal, GrantRenewal                  *renewalPermission `json:",omitempty"`
	NotAfter                                       *time.Time         `json:"not_after"`
	Name, Issuer, IdentityIssuer, CSR, Fingerprint string
	IPv4, IPv6                                     netip.Addr
	Routes                                         []netip.Prefix
	VIPs                                           []netip.Addr
	Settings                                       deploycfg.Deployment
	NodePEM, GrantPEM                              string
	Generate, IdentityOnly                         bool
}

func (m *memberRecord) setRenewal(store *issuerStore, role, peer string, policy renewalPermission, requireURL bool) error {
	dst, issuer := &m.IdentityRenewal, m.IdentityIssuer
	switch role {
	case "identity":
	case "grant":
		dst, issuer = &m.GrantRenewal, m.Issuer
		if policy.Enabled && (len(m.Grant) == 0 || m.GrantArchived || pending(store.tx, "grant", membershipKey(peer, m.cluster))) {
			return errors.New("grant is inactive")
		}
	default:
		return errors.New("unknown renewal role")
	}
	if !policy.Enabled {
		*dst = renewalPermission{}
		return nil
	}
	if m.IdentityArchived || pending(store.tx, "identity", peer) {
		return errors.New("identity is inactive")
	}
	a, err := store.get(issuer)
	if err != nil {
		return err
	}
	if requireURL && len(a.serviceURLs) == 0 {
		return fmt.Errorf("%s: configure the certificate service URL", issuer)
	}
	if policy.Until != nil {
		if store.tx.Bucket([]byte(signers)).Get([]byte(issuer)) == nil {
			return errors.New("the external issuer sets the renewal deadline")
		}
		if !policy.Until.After(time.Now()) {
			return errors.New("renewal deadline must be in the future")
		}
	}
	*dst = policy
	return nil
}

func addressKey(cluster string, ip netip.Addr) []byte {
	return append([]byte(cluster+"/"), ip.AsSlice()...)
}

func memberAddressAvailable(tx *bolt.Tx, key []byte, peer string) bool {
	owner := string(tx.Bucket([]byte(allocations)).Get(key))
	if owner == "" || owner == peer {
		return true
	}
	var until time.Time
	held := tx.Bucket([]byte(holds)).Get(key)
	return len(held) > 0 && until.UnmarshalText(held) == nil && !time.Now().Before(until)
}

func selectMemberAddress(tx *bolt.Tx, clusterID string, cluster pki.Cluster, ca pki.Issuer, requested netip.Addr, ipv4 bool, peer string) (netip.Addr, error) {
	if requested.IsValid() {
		if requested.Is4() != ipv4 || !cluster.ValidPrimary(requested) || !memberAddressAvailable(tx, addressKey(clusterID, requested), peer) {
			return netip.Addr{}, fmt.Errorf("unavailable member address %s", requested)
		}
		return requested, nil
	}
	var excluded []netip.Prefix
	for _, cert := range ca.Chain {
		for _, r := range cert.ExcludedIPRanges {
			p, err := netip.ParsePrefix(r.String())
			if err != nil {
				return netip.Addr{}, err
			}
			excluded = append(excluded, p)
		}
	}
	for _, r := range ca.Chain[0].PermittedIPRanges {
		p, err := netip.ParsePrefix(r.String())
		if err != nil {
			return netip.Addr{}, err
		}
		if p.Addr().Is4() != ipv4 {
			continue
		}
		for ip := range cluster.MemberAddresses(p, excluded...) {
			if memberAddressAvailable(tx, addressKey(clusterID, ip), peer) {
				return ip, nil
			}
		}
	}
	return netip.Addr{}, errors.New("issuer has no free member address in this family")
}

func enrollmentCSR(in memberInput, m memberRecord) (*x509.CertificateRequest, []byte, error) {
	var der, keyPEM []byte
	switch {
	case in.CSR != "":
		block, rest := pem.Decode([]byte(in.CSR))
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, nil, errors.New("expected one PEM CSR")
		}
		der = block.Bytes
	case len(m.CSR) > 0:
		der = m.CSR
	case in.Generate && len(m.Node) == 0 && !in.IdentityOnly:
		key, err := pki.GenerateKey("ed25519")
		if err != nil {
			return nil, nil, err
		}
		csr, err := pki.CreateCSR(key, pkix.Name{CommonName: in.Name})
		if err != nil {
			return nil, nil, err
		}
		der = csr.Raw
		keyPEM, err = marshalSigningKey(key, "")
		if err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, errors.New("supply the member CSR and approved SPKI fingerprint")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, nil, err
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, nil, err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(csr.RawSubjectPublicKeyInfo))
	if in.CSR != "" && !strings.EqualFold(hash, in.Fingerprint) {
		return nil, nil, errors.New("CSR fingerprint mismatch")
	}
	if len(m.Node) > 0 {
		old, e := x509.ParseCertificate(m.Node)
		if e != nil {
			return nil, nil, e
		}
		if !bytes.Equal(old.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
			return nil, nil, errors.New("CSR must match the registered identity")
		}
	}
	return csr, keyPEM, nil
}

func (store *issuerStore) verifyIdentity(issuerID string, der []byte, reissueExpired bool) (pki.PeerID, []*x509.Certificate, error) {
	var peer pki.PeerID
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return peer, nil, err
	}
	issuer, err := store.path(issuerID, cert)
	if err != nil {
		return peer, nil, err
	}
	at := time.Now()
	if reissueExpired {
		if !at.After(cert.NotAfter) {
			return peer, nil, errors.New("identity has not expired")
		}
		// The old identity must have been valid at expiry. The issuer and CRL were checked as of today.
		at = cert.NotAfter
	}
	chain := append([]*x509.Certificate{cert}, issuer.Chain...)
	root := len(chain) - 1
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		peer, _, err = pki.VerifyNode(chain[:root], chain[root], usage, at)
		if err != nil {
			return peer, nil, err
		}
	}
	return peer, chain, nil
}

// A leaf-only import uses the registered issuers. A supplied chain ends before the root.
func matchIntermediates(supplied, issuers []*x509.Certificate) bool {
	return len(supplied) == 0 || slices.EqualFunc(supplied, issuers[:len(issuers)-1], (*x509.Certificate).Equal)
}

type verifiedGrant struct {
	identity pki.Identity
	cluster  pki.Cluster
	chain    []*x509.Certificate // Leaf first, including the root.
}

// activeGrant checks both credentials and their live issuer chains.
func (m memberRecord) activeGrant(store *issuerStore) (verifiedGrant, error) {
	peer, _, err := store.verifyIdentity(m.IdentityIssuer, m.Node, false)
	if err != nil {
		return verifiedGrant{}, err
	}
	return m.verifyMembershipGrant(store, peer)
}

func (m memberRecord) verifyMembershipGrant(store *issuerStore, peer pki.PeerID) (verifiedGrant, error) {
	switch {
	case m.cluster == "":
		return verifiedGrant{}, errors.New("select a cluster")
	case m.IdentityArchived:
		return verifiedGrant{}, errors.New("node identity is archived")
	case m.GrantArchived:
		return verifiedGrant{}, errors.New("cluster grant is archived")
	case pending(store.tx, "identity", peer.String()):
		return verifiedGrant{}, errors.New("node identity withdrawal is pending")
	case pending(store.tx, "grant", membershipKey(peer.String(), m.cluster)):
		return verifiedGrant{}, errors.New("cluster grant withdrawal is pending")
	}
	grant, err := x509.ParseCertificate(m.Grant)
	if err != nil {
		return verifiedGrant{}, err
	}
	ca, cluster, err := store.grantIssuer(m.Issuer, m.cluster, grant)
	if err != nil {
		return verifiedGrant{}, err
	}
	return verifyGrant(grant, ca, cluster, peer)
}

func verifyGrant(leaf *x509.Certificate, ca pki.Issuer, cluster pki.Cluster, peer pki.PeerID) (verifiedGrant, error) {
	if err := leaf.CheckSignatureFrom(ca.Chain[0]); err != nil {
		return verifiedGrant{}, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Chain[len(ca.Chain)-1])
	chain := append([]*x509.Certificate{leaf}, ca.Chain...)
	if _, err := pki.VerifyGrant(chain, roots, cluster, peer, time.Now()); err != nil {
		return verifiedGrant{}, err
	}
	id, err := pki.ReadIdentity(leaf)
	return verifiedGrant{identity: id, cluster: cluster, chain: chain}, err
}

type enrollment struct {
	peer    string
	archive []byte
}

func (store *issuerStore) enroll(in memberInput, peer, cluster, kind string) (*enrollment, error) {
	tx := store.tx
	now := time.Now().UTC().Truncate(time.Second)
	m := memberRecord{nodeIdentity: nodeIdentity{Name: in.Name, IdentityIssuer: cmp.Or(in.IdentityIssuer, "root")}, cluster: cluster}
	var err error
	identityOnly := kind == "identity" || kind == "reissue"
	if identityOnly && cluster != "" {
		return nil, errors.New("identity issuance has no cluster scope")
	}
	if !identityOnly && cluster == "" {
		return nil, errors.New("select a cluster for grant issuance")
	}
	if peer != "" {
		m.nodeIdentity, err = read[nodeIdentity](tx, identities, peer)
		if err != nil {
			return nil, err
		}
		if m.IdentityArchived || pending(tx, "identity", peer) {
			return nil, errors.New("node identity is inactive")
		}
		if identityOnly {
			if _, _, err = store.verifyIdentity(m.IdentityIssuer, m.Node, kind == "reissue"); err != nil {
				return nil, err
			}
			if kind == "reissue" {
				if in.CSR == "" && in.NodePEM == "" {
					return nil, errors.New("expired identity requires a submitted same-key CSR and fingerprint or a new identity from its issuer")
				}
				kind = "identity"
			}
		} else {
			key := membershipKey(peer, cluster)
			if pending(tx, "grant", key) {
				return nil, errors.New("grant withdrawal is pending")
			}
			if data := tx.Bucket([]byte(memberships)).Get([]byte(key)); data != nil {
				if err := json.Unmarshal(data, &m.membership); err != nil {
					return nil, err
				}
			}
			switch {
			case kind == "readmit":
				if !m.GrantArchived {
					return nil, errors.New("readmission requires an archived grant")
				}
				m.Grants, err = leafVersions(m, "grant")
				if err != nil {
					return nil, err
				}
				m.Grant, m.GrantArchived = nil, false
				in.Issuer = cmp.Or(in.Issuer, cluster)
				kind = "grant"
			case m.GrantArchived:
				return nil, errors.New("cluster grant is archived")
			}
		}
	} else if !pki.ValidName(m.Name) {
		return nil, errors.New("expected a member name")
	}
	newGrant := !identityOnly && len(m.Grant) == 0
	if newGrant {
		m.setDeployment(in.Settings)
	}
	var csr *x509.CertificateRequest
	var key []byte
	if in.CSR != "" || kind != "grant" && in.NodePEM == "" || kind != "identity" && in.GrantPEM == "" {
		csr, key, err = enrollmentCSR(in, m)
		if err != nil {
			return nil, err
		}
		m.CSR = csr.Raw
	}
	var importedIntermediates []*x509.Certificate
	if kind != "grant" {
		var node *x509.Certificate
		if in.NodePEM != "" {
			var imported []*x509.Certificate
			imported, err = pki.ParseCertificatesPEM([]byte(in.NodePEM))
			if err == nil {
				node, importedIntermediates = imported[0], imported[1:]
			}
		} else {
			issuer, e := store.path(m.IdentityIssuer, nil)
			if e != nil {
				return nil, e
			}
			issuer.Signer, e = store.signer(m.IdentityIssuer)
			if e != nil {
				return nil, e
			}
			end, e := expiry(now, now.AddDate(0, 3, 0), in.NotAfter, issuer.Chain)
			if e != nil {
				return nil, e
			}
			node, err = issuer.IssueNode(csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), now, end)
		}
		if err != nil {
			return nil, err
		}
		if csr != nil && !bytes.Equal(node.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
			return nil, errors.New("identity and CSR keys differ")
		}
		if len(m.Node) > 0 {
			old, e := x509.ParseCertificate(m.Node)
			if e != nil {
				return nil, e
			}
			if !bytes.Equal(old.RawSubjectPublicKeyInfo, node.RawSubjectPublicKeyInfo) {
				return nil, errors.New("identity key changed")
			}
			if bytes.Equal(old.Raw, node.Raw) {
				return nil, errors.New("same identity version")
			}
			m.Identities = append(m.Identities, recordLeafVersion(m.IdentityIssuer, old))
		}
		if in.NodePEM != "" {
			for _, v := range m.Identities {
				if v.Serial == node.SerialNumber.String() {
					return nil, errors.New("identity serial already registered")
				}
			}
		}
		m.Node = node.Raw
	}
	var id pki.PeerID
	if kind == "grant" && len(m.Grant) > 0 {
		previous, e := m.activeGrant(store)
		if e != nil {
			return nil, e
		}
		old := previous.chain[0]
		// A renewal preserves the registered authorization. Changes use a reviewed replacement.
		in.Name, in.Issuer = old.Subject.CommonName, m.Issuer
		in.IPv4, in.IPv6 = previous.identity.IPv4, previous.identity.IPv6
		in.Routes, in.VIPs = previous.identity.RoutedPrefixes, previous.identity.AnycastIPs
		m.Grants = append(m.Grants, recordLeafVersion(m.Issuer, old))
		id = previous.identity.ID
	} else {
		var chain []*x509.Certificate
		id, chain, err = store.verifyIdentity(m.IdentityIssuer, m.Node, false)
		if err != nil {
			return nil, err
		}
		if !matchIntermediates(importedIntermediates, chain[1:]) {
			return nil, errors.New("identity issuer chain mismatch")
		}
	}
	if peer == "" && tx.Bucket([]byte(identities)).Get([]byte(id.String())) != nil {
		return nil, errors.New("member key already enrolled")
	}
	if kind != "identity" {
		m.Issuer = cmp.Or(in.Issuer, m.Issuer, cluster)
		in.Name = cmp.Or(in.Name, m.Name)
		if err = m.issueGrant(store, in, csr, id); err != nil {
			return nil, err
		}
		if newGrant && peer != "" {
			if _, err = m.deploymentPlan(store); err != nil {
				return nil, err
			}
		}
	}
	if in.IdentityRenewal != nil {
		if peer != "" {
			return nil, errors.New("identity renewal policy is set at enrollment")
		}
		if err = m.setRenewal(store, "identity", id.String(), *in.IdentityRenewal, true); err != nil {
			return nil, err
		}
	}
	if in.GrantRenewal != nil {
		if kind != "pair" && !newGrant {
			return nil, errors.New("grant renewal policy is set at enrollment")
		}
		if err = m.setRenewal(store, "grant", id.String(), *in.GrantRenewal, true); err != nil {
			return nil, err
		}
	}
	if peer == "" || kind == "identity" || in.CSR != "" {
		if err := put(tx, identities, id.String(), m.nodeIdentity); err != nil {
			return nil, err
		}
	}
	if cluster != "" {
		if err = m.saveMembership(tx, id.String()); err != nil {
			return nil, err
		}
	}
	result := &enrollment{peer: id.String()}
	if peer == "" && kind != "identity" {
		result.archive, err = bundle(store, m, key)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// issueGrant verifies the signed or imported grant and reserves its addresses in the same transaction.
func (m *memberRecord) issueGrant(store *issuerStore, in memberInput, csr *x509.CertificateRequest, peer pki.PeerID) error {
	tx := store.tx
	owner := peer.String()
	ca, cluster, err := store.grantIssuer(m.Issuer, m.cluster, nil)
	if err != nil {
		return err
	}
	var grant *x509.Certificate
	if in.GrantPEM != "" {
		chain, e := pki.ParseCertificatesPEM([]byte(in.GrantPEM))
		if e != nil {
			return e
		}
		if !matchIntermediates(chain[1:], ca.Chain) {
			return errors.New("grant issuer chain mismatch")
		}
		grant = chain[0]
	} else {
		ca.Signer, err = store.signer(m.Issuer)
		if err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Second)
		end, e := expiry(now, now.AddDate(0, 3, 0), in.NotAfter, ca.Chain)
		if e != nil {
			return e
		}
		v4, e := selectMemberAddress(tx, m.cluster, cluster, ca, in.IPv4, true, owner)
		if e != nil {
			return e
		}
		v6, e := selectMemberAddress(tx, m.cluster, cluster, ca, in.IPv6, false, owner)
		if e != nil {
			return e
		}
		grant, err = ca.IssueGrant(csr, pki.Enrollment{Name: in.Name, IPv4: v4, IPv6: v6, Scope: pki.Scope{Network: cluster.Network(), AnycastIPs: in.VIPs, RoutedPrefixes: in.Routes}, PublicKeyHash: peer, NotBefore: now, NotAfter: end})
		if err != nil {
			return err
		}
	}
	serial := grant.SerialNumber.String()
	// The workspace list can already contain the serial of an imported grant.
	if _, found := store.loaded[m.Issuer].revokedAt[serial]; found {
		return fmt.Errorf("issuer %s revoked serial %s", m.Issuer, grant.SerialNumber)
	}
	verified, err := verifyGrant(grant, ca, cluster, peer)
	if err != nil {
		return err
	}
	ident := verified.identity
	for _, v := range m.Grants {
		if v.Issuer == m.Issuer && v.Serial == serial {
			return errors.New("grant serial already registered")
		}
	}
	if in.GrantPEM != "" && len(m.Grant) > 0 {
		old, err := x509.ParseCertificate(m.Grant)
		if err != nil {
			return err
		}
		before, err := pki.ReadIdentity(old)
		if err != nil {
			return err
		}
		if old.Subject.String() != grant.Subject.String() || before.Addresses != ident.Addresses || !slices.Equal(before.AnycastIPs, ident.AnycastIPs) || !slices.Equal(before.RoutedPrefixes, ident.RoutedPrefixes) {
			return errors.New("use a reviewed grant replacement to change permissions")
		}
	}
	for _, addr := range []netip.Addr{ident.IPv4, ident.IPv6} {
		key := addressKey(m.cluster, addr)
		if in.GrantPEM != "" && !memberAddressAvailable(tx, key, owner) {
			return fmt.Errorf("unavailable member address %s", addr)
		}
		if err = tx.Bucket([]byte(allocations)).Put(key, []byte(owner)); err != nil {
			return err
		}
		if err = tx.Bucket([]byte(holds)).Delete(key); err != nil {
			return err
		}
	}
	m.Grant = grant.Raw
	return nil
}
