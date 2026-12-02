package authority

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	bolt "go.etcd.io/bbolt"
)

type authority struct {
	ExternalServices   []string `json:",omitempty"`
	DefaultStaticPeers []string `json:",omitempty"`
	DistributionPoints []string `json:",omitempty"`
	Parent             string
	Cert, CRL          []byte
	Alias              string
	Archived           bool
}

// issuerStore caches parsed records for one transaction. Signing operations also use the panel's unlocked keys.
type issuerStore struct {
	crlLimit int
	tx       *bolt.Tx
	loaded   map[string]*parsedAuthority
	unlocked *sync.Map
}
type parsedAuthority struct {
	serviceURLs    []string
	crlURLs        []string
	effectiveScope pki.Scope
	authority
	cert      *x509.Certificate
	list      *x509.RevocationList
	revokedAt map[string]time.Time
}

func revocationTimes(list *x509.RevocationList) map[string]time.Time {
	times := make(map[string]time.Time, len(list.RevokedCertificateEntries))
	for _, entry := range list.RevokedCertificateEntries {
		times[entry.SerialNumber.String()] = entry.RevocationTime
	}
	return times
}

func (s *issuerStore) get(id string) (*parsedAuthority, error) {
	if a := s.loaded[id]; a != nil {
		return a, nil
	}
	record, err := read[authority](s.tx, authorities, id)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(record.Cert)
	if err != nil {
		return nil, err
	}
	list, err := x509.ParseRevocationList(record.CRL)
	if err != nil {
		return nil, err
	}
	a := &parsedAuthority{authority: record, cert: cert, list: list, revokedAt: revocationTimes(list)}
	scope, present, err := pki.CertificateScope(cert)
	if err != nil {
		return nil, err
	}
	var parent *parsedAuthority
	if record.Parent != "" {
		parent, err = s.get(record.Parent)
		if err != nil {
			return nil, err
		}
	}
	if !present && record.Parent != "" {
		scope = parent.effectiveScope
		scope.Cluster = false
	}
	a.effectiveScope = scope
	a.serviceURLs = record.ExternalServices
	if s.tx.Bucket([]byte(signers)).Get([]byte(id)) != nil {
		if data := s.tx.Bucket([]byte(settings)).Get([]byte("serviceURLs")); data != nil {
			if err := json.Unmarshal(data, &a.serviceURLs); err != nil {
				return nil, err
			}
		}
	} else if len(a.serviceURLs) == 0 && a.Parent != "" && s.tx.Bucket([]byte(signers)).Get([]byte(a.Parent)) == nil {
		a.serviceURLs = parent.serviceURLs
	}
	a.crlURLs = a.DistributionPoints
	if len(a.crlURLs) == 0 {
		for _, base := range a.serviceURLs {
			a.crlURLs = append(a.crlURLs, pkihttp.CRLURL(base, pkihttp.Fingerprint(record.Cert)))
		}
	}
	if s.loaded == nil {
		s.loaded = make(map[string]*parsedAuthority)
	}
	s.loaded[id] = a
	return a, nil
}

// clusterOf follows the stored issuer chain to the child of the ordinary root.
func (s *issuerStore) clusterOf(id string) (string, error) {
	for id != "" && id != "root" {
		a, err := s.get(id)
		if err != nil {
			return "", err
		}
		if a.Parent == "root" {
			if _, err := pki.ReadClusterCA(a.cert); err != nil {
				return "", err
			}
			return id, nil
		}
		id = a.Parent
	}
	return "", errors.New("expected a cluster or site issuer")
}

// issuerBranch returns the issuer and its descendants using only the stored parent IDs.
func issuerBranch(tx *bolt.Tx, id string) (map[string]bool, error) {
	children := make(map[string][]string)
	err := tx.Bucket([]byte(authorities)).ForEach(func(key, value []byte) error {
		var link struct{ Parent string }
		if err := json.Unmarshal(value, &link); err != nil {
			return err
		}
		children[link.Parent] = append(children[link.Parent], string(key))
		return nil
	})
	if err != nil {
		return nil, err
	}
	branch := make(map[string]bool)
	queue := []string{id}
	for i := 0; i < len(queue); i++ {
		branch[queue[i]] = true
		queue = append(queue, children[queue[i]]...)
	}
	return branch, nil
}

func (s *issuerStore) path(id string, child *x509.Certificate) (pki.Issuer, error) {
	var path pki.Issuer
	now := time.Now()
	for id != "" {
		a, err := s.get(id)
		if err != nil {
			return path, err
		}
		if a.Archived || pending(s.tx, "ca", id) {
			return path, fmt.Errorf("issuer %s is inactive", id)
		}
		if child != nil {
			if !bytes.Equal(child.RawIssuer, a.cert.RawSubject) || child.CheckSignatureFrom(a.cert) != nil {
				return path, fmt.Errorf("certificate not signed by %s", id)
			}
			if _, ok := a.revokedAt[child.SerialNumber.String()]; ok {
				return path, fmt.Errorf("issuer %s revoked serial %s", id, child.SerialNumber)
			}
		}
		if now.Before(a.list.ThisUpdate) {
			return path, fmt.Errorf("the %s CRL is dated in the future", id)
		}
		// An unpublished local issuer owns its withdrawal records. NextUpdate
		// governs distributed lists and copies obtained from external issuers.
		if !now.Before(a.list.NextUpdate) && (len(a.crlURLs) > 0 || s.tx.Bucket([]byte(signers)).Get([]byte(id)) == nil) {
			return path, fmt.Errorf("refresh the expired %s CRL", id)
		}
		if len(path.Chain) == 0 {
			path.CRLURLs = a.crlURLs
		}
		path.Chain = append(path.Chain, a.cert)
		child, id = a.cert, a.Parent
	}
	return path, pki.ValidateIssuerChain(path.Chain, now)
}

func (s *issuerStore) grantIssuer(id, clusterID string, grant *x509.Certificate) (pki.Issuer, pki.Cluster, error) {
	cluster, err := s.clusterOf(id)
	if err != nil {
		return pki.Issuer{}, pki.Cluster{}, err
	}
	if cluster != clusterID {
		return pki.Issuer{}, pki.Cluster{}, errors.New("issuer belongs to another cluster")
	}
	path, err := s.path(id, grant)
	if err != nil {
		return pki.Issuer{}, pki.Cluster{}, err
	}
	scope, err := pki.ReadClusterCA(path.Chain[len(path.Chain)-2])
	return path, scope, err
}

type authorityInput struct {
	ID, Parent, Network                          string
	DistributionPoints                           []string
	IdentityCA                                   bool
	MaxPathLen                                   int `json:",omitempty"`
	Prefixes, Routes, Pools                      []netip.Prefix
	Certificate, Key, Password, CRL, Fingerprint string
	FirstCRL                                     bool
	NotAfter                                     *time.Time `json:"not_after"`
}

type signingLimits struct {
	Expires          time.Time
	RemainingCADepth int
}

// The chain runs from the selected issuer to its root. Each CA below a
// constrained ancestor consumes one level of that ancestor's path length.
func chainSigningLimits(chain []*x509.Certificate) signingLimits {
	limits := signingLimits{Expires: chain[0].NotAfter, RemainingCADepth: -1}
	for depth, cert := range chain {
		if cert.NotAfter.Before(limits.Expires) {
			limits.Expires = cert.NotAfter
		}
		if cert.MaxPathLenZero || cert.MaxPathLen > 0 {
			remaining := cert.MaxPathLen - depth
			if limits.RemainingCADepth < 0 || remaining < limits.RemainingCADepth {
				limits.RemainingCADepth = remaining
			}
		}
	}
	return limits
}

// expiry resolves an explicit deadline or applies the bounded signing default.
func expiry(now, fallback time.Time, requested *time.Time, parents []*x509.Certificate) (time.Time, error) {
	end := fallback
	if requested != nil {
		end = requested.UTC().Truncate(time.Second)
	}
	for _, parent := range parents {
		if end.After(parent.NotAfter) {
			if requested != nil {
				return time.Time{}, fmt.Errorf("issuer %s expires at %s", parent.Subject, parent.NotAfter.Format(time.RFC3339))
			}
			end = parent.NotAfter
		}
	}
	if !end.After(now) {
		return time.Time{}, errors.New("expiry must be after issuance")
	}
	return end, nil
}

func (store *issuerStore) addAuthority(in authorityInput) error {
	tx := store.tx
	if !pki.ValidName(in.ID) || in.ID == "." || in.ID == ".." || tx.Bucket([]byte(authorities)).Get([]byte(in.ID)) != nil {
		return errors.New("a unique lowercase issuer name is required")
	}
	var parent pki.Issuer
	var err error
	if (in.ID == "root") != (in.Parent == "") {
		return errors.New("only the ordinary root has no parent")
	}
	if in.MaxPathLen < 0 || in.MaxPathLen > 0 && (!in.IdentityCA || in.Parent == "" || in.Certificate != "") {
		return errors.New("a delegation depth can only be set to a non-negative value when creating an identity CA")
	}
	if in.Parent != "" {
		parent, err = store.path(in.Parent, nil)
		if err != nil {
			return err
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	record := authority{Parent: in.Parent}
	for _, point := range in.DistributionPoints {
		point = strings.TrimSpace(point)
		if !pki.ValidCRLURL(point) {
			return errors.New("invalid CRL distribution point")
		}
		if !slices.Contains(record.DistributionPoints, point) {
			record.DistributionPoints = append(record.DistributionPoints, point)
		}
	}
	var signer crypto.Signer
	var key []byte
	var cert *x509.Certificate
	if in.Certificate != "" {
		if in.NotAfter != nil {
			return errors.New("imported certificate defines its expiry")
		}
		cert, err = importCA(in, parent, now)
		if err != nil {
			return err
		}
		if in.Key != "" {
			signer, key, err = importSigningKey(in.Key, in.Password, cert)
		} else if in.Password != "" {
			return errors.New("password supplied without a CA key")
		}
	} else {
		if in.Parent != "" {
			parent.Signer, err = store.signer(in.Parent)
			if err != nil {
				return err
			}
		}
		signer, err = pki.GenerateKey("ed25519")
		if err != nil {
			return err
		}
		cert, err = createCA(signer, in, parent, now)
		if err != nil {
			return err
		}
		key, err = marshalSigningKey(signer, in.Password)
	}
	if err != nil {
		return err
	}
	record.Cert = cert.Raw
	if in.Parent != "" {
		if _, err = store.path(in.Parent, cert); err != nil {
			return err
		}
	}
	if signer != nil {
		if in.Password != "" {
			id := in.ID
			tx.OnCommit(func() { store.unlocked.Store(id, signer) })
		}
		if err = tx.Bucket([]byte(signers)).Put([]byte(in.ID), key); err != nil {
			return err
		}
	}
	// A certificate must have one CRL sequence in this workspace.
	err = tx.Bucket([]byte(authorities)).ForEach(func(_, v []byte) error {
		var a authority
		if e := json.Unmarshal(v, &a); e != nil {
			return e
		}
		c, e := x509.ParseCertificate(a.Cert)
		if e != nil {
			return e
		}
		if bytes.Equal(c.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
			return errors.New("issuer key already managed")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if in.CRL != "" {
		list, err := pki.ParseFullCRL([]byte(in.CRL), cert)
		if err != nil {
			return err
		}
		if list.ThisUpdate.After(now) {
			return errors.New("CRL is dated in the future")
		}
		record.CRL = list.Raw
	}
	if err = tx.Bucket([]byte(fingerprints)).Put([]byte(pkihttp.Fingerprint(record.Cert)), []byte(in.ID)); err != nil {
		return err
	}
	if err = put(tx, authorities, in.ID, record); err != nil {
		return err
	}
	if in.CRL != "" {
		return nil
	}
	_, err = store.publishCRL(in.ID, signer)
	return err
}

func importCA(in authorityInput, parent pki.Issuer, now time.Time) (*x509.Certificate, error) {
	certs, err := pki.ParseCertificatesPEM([]byte(in.Certificate))
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, errors.New("expected one certificate")
	}
	cert := certs[0]
	chain := append([]*x509.Certificate{cert}, parent.Chain...)
	if err = pki.ValidateIssuerChain(chain, now); err != nil {
		return nil, err
	}
	if in.Key == "" && in.CRL == "" {
		return nil, errors.New("public issuer requires its signed full CRL")
	}
	if in.ID == "root" && in.Key == "" && !strings.EqualFold(in.Fingerprint, fmt.Sprintf("%x", sha256.Sum256(cert.Raw))) {
		return nil, errors.New("confirm the trusted root certificate SHA-256 fingerprint")
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, errors.New("issuer requires CRL signing usage")
	}
	if in.Parent != "" {
		scope, _, err := pki.CertificateScope(cert)
		if err != nil || in.IdentityCA != slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
			scope.Cluster != (in.Parent == "root" && !in.IdentityCA) {
			return nil, errors.New("certificate role does not match the issuer hierarchy")
		}
	}
	if in.CRL == "" && !in.FirstCRL {
		return nil, errors.New("supply the last full CRL or confirm this issuer has never published a CRL")
	}
	return cert, nil
}

func createCA(key crypto.Signer, in authorityInput, parent pki.Issuer, now time.Time) (*x509.Certificate, error) {
	if in.Key != "" || in.CRL != "" {
		return nil, errors.New("issuer certificate required for import")
	}
	fallback := now.AddDate(10, 0, 0)
	if len(parent.Chain) != 0 {
		fallback = parent.Chain[0].NotAfter
	}
	end, err := expiry(now, fallback, in.NotAfter, parent.Chain)
	if err != nil {
		return nil, err
	}
	profile := pki.CAProfile{Subject: pkix.Name{CommonName: in.ID}, NotBefore: now, NotAfter: end, MaxPathLen: -1, PermittedIPs: in.Prefixes}
	if in.ID == "root" {
		return pki.CreateRoot(key, profile)
	}

	if in.IdentityCA {
		if slices.Contains(parent.Chain[0].ExtKeyUsage, x509.ExtKeyUsageCodeSigning) || len(in.Prefixes)+len(in.Routes)+len(in.Pools) > 0 {
			return nil, errors.New("identity CA requires an ordinary parent and no network scope")
		}
		profile.MaxPathLen = in.MaxPathLen
	} else {
		if in.Parent != "root" {
			for _, cert := range parent.Chain {
				scope, present, err := pki.CertificateScope(cert)
				if err != nil {
					return nil, err
				}
				if present {
					in.Network = scope.Network
					break
				}
			}
		}
		profile.Scope = &pki.Scope{Cluster: in.Parent == "root", Network: in.Network, RoutedPrefixes: in.Routes, AnycastPools: in.Pools}
		if depth := chainSigningLimits(parent.Chain).RemainingCADepth; depth > 0 {
			profile.MaxPathLen = depth - 1
		}
	}
	csr, err := pki.CreateCSR(key, profile.Subject)
	if err != nil {
		return nil, err
	}
	return parent.IssueCA(csr, profile, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
}
