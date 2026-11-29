package authority

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/pki"

	bolt "go.etcd.io/bbolt"
)

type leafVersion struct {
	Issuer, Serial  string
	From, Until     time.Time
	DER             []byte
	OnlineSuccessor bool `json:",omitempty"`
}

func leaf(issuer string, c *x509.Certificate) leafVersion {
	return leafVersion{Issuer: issuer, Serial: c.SerialNumber.String(), From: c.NotBefore, Until: c.NotAfter, DER: c.Raw}
}

type renewalPermission struct {
	Enabled bool
	Until   *time.Time `json:",omitempty"`
}

type member struct {
	IdentityRenewal, GrantRenewal   renewalPermission
	Name, Issuer                    string
	Node, Grant, CSR                []byte
	Identities, Grants              []leafVersion
	IdentityArchived, GrantArchived bool
	ExtraIssuers                    []string
	Config                          deploycfg.Deployment
}
type memberInput struct {
	NotAfter                       *time.Time `json:"not_after"`
	ExtraIssuers                   []string
	Name, Issuer, CSR, Fingerprint string
	IPv4, IPv6                     netip.Addr
	Routes                         []netip.Prefix
	VIPs                           []netip.Addr
	Settings                       deploycfg.Deployment
	NodePEM, GrantPEM              string
	Generate, IdentityOnly         bool
}

func memberAddressAvailable(tx *bolt.Tx, ip netip.Addr, peer string) bool {
	owner := string(tx.Bucket([]byte(allocations)).Get(ip.AsSlice()))
	if owner == "" || owner == peer {
		return true
	}
	var until time.Time
	held := tx.Bucket([]byte(holds)).Get(ip.AsSlice())
	return len(held) > 0 && until.UnmarshalText(held) == nil && !time.Now().Before(until)
}

func selectMemberAddress(tx *bolt.Tx, cluster pki.Cluster, ca pki.Issuer, requested netip.Addr, ipv4 bool, peer string) (netip.Addr, error) {
	if requested.IsValid() {
		if requested.Is4() != ipv4 || !cluster.ValidPrimary(requested) || !memberAddressAvailable(tx, requested, peer) {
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
			if memberAddressAvailable(tx, ip, peer) {
				return ip, nil
			}
		}
	}
	return netip.Addr{}, errors.New("issuer has no free member address in this family")
}

func requestKey(in memberInput, m member) (*x509.CertificateRequest, []byte, error) {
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

func verifiedNode(store *issuerStore, der []byte, reissueExpired bool) (pki.PeerID, error) {
	var peer pki.PeerID
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return peer, err
	}
	root, err := store.path("root", cert)
	if err != nil {
		return peer, err
	}
	at := time.Now()
	if reissueExpired {
		if !at.After(cert.NotAfter) {
			return peer, errors.New("identity has not expired")
		}
		// The old identity must have been valid at expiry. The issuer and CRL were checked as of today.
		at = cert.NotAfter
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		peer, err = pki.VerifyNode(cert, root.Chain[0], usage, at)
		if err != nil {
			return peer, err
		}
	}
	return peer, nil
}

type verifiedGrant struct {
	identity pki.Identity
	cluster  pki.Cluster
	chain    []*x509.Certificate // Leaf first, including the root.
}

// activeGrant checks both credentials and their live issuer chains.
func (m member) activeGrant(store *issuerStore) (verifiedGrant, error) {
	peer, err := verifiedNode(store, m.Node, false)
	if err != nil {
		return verifiedGrant{}, err
	}
	return m.grantFor(store, peer)
}

func (m member) grantFor(store *issuerStore, peer pki.PeerID) (verifiedGrant, error) {
	switch {
	case m.IdentityArchived:
		return verifiedGrant{}, errors.New("node identity is archived")
	case m.GrantArchived:
		return verifiedGrant{}, errors.New("cluster grant is archived")
	case pending(store.tx, "identity", peer.String()):
		return verifiedGrant{}, errors.New("node identity withdrawal is pending")
	case pending(store.tx, "grant", peer.String()):
		return verifiedGrant{}, errors.New("cluster grant withdrawal is pending")
	}
	grant, err := x509.ParseCertificate(m.Grant)
	if err != nil {
		return verifiedGrant{}, err
	}
	ca, err := store.path(m.Issuer, grant)
	if err != nil {
		return verifiedGrant{}, err
	}
	if len(ca.Chain) < 2 {
		return verifiedGrant{}, errors.New("expected a grant issuer")
	}
	cluster, err := pki.ReadClusterCA(ca.Chain[len(ca.Chain)-2])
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

func (store *issuerStore) enroll(in memberInput, peer, kind string) (*enrollment, error) {
	tx := store.tx
	now := time.Now().UTC().Truncate(time.Second)
	m := member{Name: in.Name, Issuer: cmp.Or(in.Issuer, "cluster")}
	var err error
	if peer != "" {
		m, err = read[member](tx, members, peer)
		if err != nil {
			return nil, err
		}
		if m.IdentityArchived || pending(tx, "identity", peer) {
			return nil, errors.New("node identity is inactive")
		}
		if kind == "identity" || kind == "reissue" {
			if _, err = verifiedNode(store, m.Node, kind == "reissue"); err != nil {
				return nil, err
			}
		}
		switch kind {
		case "reissue":
			if in.CSR == "" && in.NodePEM == "" {
				return nil, errors.New("expired identity requires a submitted same-key CSR and fingerprint or a new root-signed identity")
			}
			kind = "identity"
		case "grant", "readmit":
			if pending(tx, "grant", peer) {
				return nil, errors.New("grant withdrawal is pending")
			}
			if kind == "readmit" {
				if !m.GrantArchived || len(m.Grant) == 0 {
					return nil, errors.New("readmission requires an archived grant")
				}
				old, e := x509.ParseCertificate(m.Grant)
				if e != nil {
					return nil, e
				}
				m.Grants = append(m.Grants, leaf(m.Issuer, old))
				m.Grant, m.GrantArchived = nil, false
				in.Issuer = cmp.Or(in.Issuer, "cluster")
				kind = "grant"
			} else if m.GrantArchived {
				return nil, errors.New("cluster grant is archived")
			}
		}
	} else if !pki.ValidName(m.Name) {
		return nil, errors.New("expected a member name")
	}
	newDeployment := kind == "grant" && len(m.Grant) == 0
	if peer == "" || newDeployment {
		m.setDeployment(in.Settings, in.ExtraIssuers)
	}
	if kind != "identity" && kind != "grant" && kind != "pair" {
		return nil, errors.New("unknown certificate kind")
	}
	if peer == "" && kind == "grant" {
		return nil, errors.New("register the identity first")
	}
	var csr *x509.CertificateRequest
	var key []byte
	if in.CSR != "" || kind != "grant" && in.NodePEM == "" || kind != "identity" && in.GrantPEM == "" {
		csr, key, err = requestKey(in, m)
		if err != nil {
			return nil, err
		}
		m.CSR = csr.Raw
	}
	if kind != "grant" {
		var node *x509.Certificate
		if in.NodePEM != "" {
			node, err = parseSingleCertificate(in.NodePEM)
		} else {
			root, e := store.path("root", nil)
			if e != nil {
				return nil, e
			}
			root.Signer, e = store.signer("root")
			if e != nil {
				return nil, e
			}
			end, e := expiry(now, now.AddDate(0, 3, 0), in.NotAfter, root.Chain)
			if e != nil {
				return nil, e
			}
			node, err = root.IssueNode(csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), now, end)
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
			m.Identities = append(m.Identities, leaf("root", old))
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
		m.Grants = append(m.Grants, leaf(m.Issuer, old))
		id = previous.identity.ID
	} else {
		id, err = verifiedNode(store, m.Node, false)
		if err != nil {
			return nil, err
		}
	}
	if peer == "" && tx.Bucket([]byte(members)).Get([]byte(id.String())) != nil {
		return nil, errors.New("member key already enrolled")
	}
	if kind != "identity" {
		m.Issuer = cmp.Or(in.Issuer, m.Issuer)
		in.Name = cmp.Or(in.Name, m.Name)
		if err = m.issueGrant(store, in, csr, id); err != nil {
			return nil, err
		}
		if newDeployment {
			if _, err = m.deploymentPlan(store, false); err != nil {
				return nil, err
			}
		}
	}
	if err = put(tx, members, id.String(), m); err != nil {
		return nil, err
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
func (m *member) issueGrant(store *issuerStore, in memberInput, csr *x509.CertificateRequest, peer pki.PeerID) error {
	tx := store.tx
	owner := peer.String()
	ca, err := store.path(m.Issuer, nil)
	if err != nil {
		return err
	}
	if len(ca.Chain) < 2 {
		return errors.New("expected a grant issuer")
	}
	cluster, err := pki.ReadClusterCA(ca.Chain[len(ca.Chain)-2])
	if err != nil {
		return err
	}
	var grant *x509.Certificate
	if in.GrantPEM != "" {
		chain, e := pki.ParseCertificatesPEM([]byte(in.GrantPEM))
		if e != nil {
			return e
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
		v4, e := selectMemberAddress(tx, cluster, ca, in.IPv4, true, owner)
		if e != nil {
			return e
		}
		v6, e := selectMemberAddress(tx, cluster, ca, in.IPv6, false, owner)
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
		if in.GrantPEM != "" && !memberAddressAvailable(tx, addr, owner) {
			return fmt.Errorf("unavailable member address %s", addr)
		}
		if err = tx.Bucket([]byte(allocations)).Put(addr.AsSlice(), []byte(owner)); err != nil {
			return err
		}
		if err = tx.Bucket([]byte(holds)).Delete(addr.AsSlice()); err != nil {
			return err
		}
	}
	m.Grant = grant.Raw
	return nil
}
