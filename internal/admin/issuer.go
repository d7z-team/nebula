package admin

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"time"

	"gopkg.d7z.net/nebula/pki"

	bolt "go.etcd.io/bbolt"
)

type authority struct {
	DefaultStaticPeers []string `json:",omitempty"`
	URL, Via           string
	Parent             string
	Cert, CRL          []byte
	Alias              string
	Archived           bool
}

// issuerStore caches parsed records for one transaction. Signing operations also use the panel's unlocked keys.
type issuerStore struct {
	tx       *bolt.Tx
	loaded   map[string]*parsedAuthority
	unlocked *sync.Map
}
type parsedAuthority struct {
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
	if s.loaded == nil {
		s.loaded = make(map[string]*parsedAuthority)
	}
	s.loaded[id] = a
	return a, nil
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
			if _, ok := a.revokedAt[child.SerialNumber.String()]; ok {
				return path, fmt.Errorf("issuer %s revoked serial %s", id, child.SerialNumber)
			}
		}
		if now.Before(a.list.ThisUpdate) {
			return path, fmt.Errorf("the %s CRL is dated in the future", id)
		}
		// An unpublished local issuer owns its withdrawal records. NextUpdate
		// governs distributed lists and copies obtained from external issuers.
		if !now.Before(a.list.NextUpdate) && (a.URL != "" || s.tx.Bucket([]byte(signers)).Get([]byte(id)) == nil) {
			return path, fmt.Errorf("refresh the expired %s CRL", id)
		}
		path.Chain = append(path.Chain, a.cert)
		child, id = a.cert, a.Parent
	}
	return path, pki.ValidateIssuerChain(path.Chain, now)
}

type authorityInput struct {
	ID, Parent, Network                          string
	Prefixes, Routes, Pools                      []netip.Prefix
	Certificate, Key, Password, CRL, Fingerprint string
	FirstCRL                                     bool
	NotAfter                                     *time.Time `json:"not_after"`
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
	switch in.ID {
	case "root":
		if in.Parent != "" {
			return errors.New("root has no parent")
		}
	case "cluster":
		if in.Parent != "root" {
			return errors.New("cluster requires the root issuer")
		}
	default:
		if in.Parent == "" || in.Parent == "root" {
			return errors.New("site requires a cluster or site issuer")
		}
	}
	if in.Parent != "" {
		parent, err = store.path(in.Parent, nil)
		if err != nil {
			return err
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	record := authority{Parent: in.Parent}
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
	if err = put(tx, authorities, in.ID, record); err != nil {
		return err
	}
	if in.CRL != "" {
		return nil
	}
	_, err = store.publishCRL(in.ID, signer)
	return err
}

func parseSingleCertificate(value string) (*x509.Certificate, error) {
	certs, err := pki.ParseCertificatesPEM([]byte(value))
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, errors.New("expected one certificate")
	}
	return certs[0], nil
}

func importCA(in authorityInput, parent pki.Issuer, now time.Time) (*x509.Certificate, error) {
	cert, err := parseSingleCertificate(in.Certificate)
	if err != nil {
		return nil, err
	}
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
	if in.ID != "root" && in.ID != "cluster" {
		scope, present, err := pki.CertificateScope(cert)
		if err != nil || !present || scope.Cluster {
			return nil, errors.New("expected scoped site CA")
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

	if in.ID != "cluster" {
		scope, _, err := pki.CertificateScope(parent.Chain[0])
		if err != nil {
			return nil, err
		}
		in.Network = scope.Network
	}
	profile.Scope = &pki.Scope{Cluster: in.ID == "cluster", Network: in.Network, RoutedPrefixes: in.Routes, AnycastPools: in.Pools}
	if n := parent.Chain[0].MaxPathLen; n > 0 {
		profile.MaxPathLen = n - 1
	}
	csr, err := pki.CreateCSR(key, profile.Subject)
	if err != nil {
		return nil, err
	}
	return parent.IssueCA(csr, profile, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
}

// publishCRL uses the new CA key for its first CRL and resolves existing signers on demand.
func (store *issuerStore) publishCRL(id string, signer crypto.Signer, serials ...string) (string, error) {
	tx := store.tx
	a, err := read[authority](tx, authorities, id)
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(a.Cert)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return "", errors.New("issuer outside validity window")
	}
	next := &x509.RevocationList{Number: new(big.Int), ThisUpdate: now, NextUpdate: now.AddDate(0, 0, 30)}
	if len(a.CRL) > 0 {
		prev, e := x509.ParseRevocationList(a.CRL)
		if e != nil {
			return "", e
		}
		if prev.ThisUpdate.After(now) {
			return "", errors.New("clock precedes the last CRL")
		}
		next.Number.Set(prev.Number)
		next.RevokedCertificateEntries = prev.RevokedCertificateEntries
	}
	before := len(next.RevokedCertificateEntries)
	var recorded map[string]time.Time
	for _, serial := range serials {
		if serial == "" {
			continue
		}
		n, ok := new(big.Int).SetString(serial, 10)
		if !ok || n.Sign() <= 0 || n.BitLen() > 160 {
			return "", errors.New("invalid decimal certificate serial")
		}
		if recorded == nil {
			recorded = revocationTimes(next)
		}
		key := n.String()
		if _, found := recorded[key]; found {
			continue
		}
		recorded[key] = now
		next.RevokedCertificateEntries = append(next.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: now})
	}
	if len(serials) > 0 && serials[0] != "" && before == len(next.RevokedCertificateEntries) {
		return next.Number.String(), nil
	}
	if signer == nil {
		signer, err = store.signer(id)
		if err != nil {
			return "", err
		}
	}
	next.Number.Add(next.Number, big.NewInt(1))
	a.CRL, err = x509.CreateRevocationList(rand.Reader, next, cert, signer)
	if err != nil {
		return "", err
	}
	if err := put(tx, authorities, id, a); err != nil {
		return "", err
	}
	return next.Number.String(), nil
}
