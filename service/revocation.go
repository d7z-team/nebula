package service

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/internal/deploycfg"
	"gopkg.d7z.net/nebula/internal/pkihttp"
	"gopkg.d7z.net/nebula/pki"
	"gopkg.d7z.net/nebula/service/localapi"
)

// PKIX scopes a CRL to its issuer name and signing key, including CA renewals.
type issuerID struct{ subject, key string }

func issuerOf(c *x509.Certificate) issuerID {
	return issuerID{string(c.RawSubject), string(c.RawSubjectPublicKeyInfo)}
}

type denyList struct {
	peers        map[nebula.PeerID]bool
	certificates map[string]bool
	issuers      map[issuerID]*issuerPolicy
}

type issuerPolicy struct {
	serials map[string]bool
	until   time.Time
}

type revocations struct {
	offlineCheck bool
	manual       denyList
	sources      []*crlSource
	initialPoll  []*crlSource
	active       atomic.Pointer[denyList]
}

func (r *revocations) check(ctx context.Context, check nebula.ChainCheck) (time.Time, error) {
	list := r.active.Load()
	if list.peers[check.Member] {
		return time.Time{}, fmt.Errorf("revoked peer %s", check.Member)
	}
	var deadline time.Time
	now := time.Now()
	for i, cert := range check.Chain {
		if list.certificates[string(cert.Raw)] {
			return time.Time{}, fmt.Errorf("revoked certificate %s serial %s", cert.Issuer, cert.SerialNumber)
		}
		if i+1 == len(check.Chain) || len(list.issuers) == 0 {
			continue
		}
		issuer := check.Chain[i+1]
		policy, managed := list.issuers[issuerOf(issuer)]
		if !managed {
			continue
		}
		if policy != nil && policy.serials[cert.SerialNumber.String()] {
			return time.Time{}, fmt.Errorf("revoked certificate %s serial %s", cert.Issuer, cert.SerialNumber)
		}
		if r.offlineCheck {
			continue
		}
		if policy == nil || !now.Before(policy.until) {
			return time.Time{}, fmt.Errorf("no current CRL for %s", issuer.Subject)
		}
		if deadline.IsZero() || policy.until.Before(deadline) {
			deadline = policy.until
		}
	}
	return deadline, ctx.Err()
}

func (r *revocations) loadManual(c *settings) error {
	list := denyList{peers: make(map[nebula.PeerID]bool), certificates: make(map[string]bool)}
	for _, peer := range c.Revocation.DenyPeers {
		if peer == (nebula.PeerID{}) {
			return errors.New("revocation.deny_peers: empty PeerID")
		}
		list.peers[peer] = true
	}
	for _, name := range c.Revocation.DenyCertificates {
		cert, err := readCertificate(c.resolve(name))
		if err != nil {
			return fmt.Errorf("revocation.deny_certificates: %w", err)
		}
		list.certificates[string(cert.Raw)] = true
	}
	r.manual = list
	return nil
}

// publish installs an immutable union. Revalidate only when a decision changed.
func (r *revocations) publish() bool {
	next := r.manual
	next.issuers = make(map[issuerID]*issuerPolicy, len(r.sources))
	for _, s := range r.sources {
		next.issuers[issuerOf(s.ca)] = s.policy
	}
	old := r.active.Load()
	if old != nil && maps.Equal(old.peers, next.peers) && maps.Equal(old.certificates, next.certificates) && maps.Equal(old.issuers, next.issuers) {
		return false
	}
	r.active.Store(&next)
	return true
}

type crlSource struct {
	deploycfg.CRLSource
	cache        string
	minimum      *big.Int
	lastError    string
	ca           *x509.Certificate
	current      *x509.RevocationList
	policy       *issuerPolicy
	accepted     time.Time
	pending      bool
	reportResult bool
}

func (c *config) openRevocations(ctx context.Context, check bool) (*revocations, error) {
	r := &revocations{offlineCheck: check}
	if err := r.loadManual(c.settings); err != nil {
		return nil, err
	}
	if c.Revocation.Interval <= 0 {
		return nil, errors.New("revocation.interval must be positive")
	}
	onPath := make(map[string]*x509.Certificate)
	if len(c.Revocation.CRLs) > 0 {
		certs, err := pki.ParseChain(c.opts.Auth.Certificates.Grant)
		if err != nil {
			return nil, err
		}
		for _, cert := range append(certs[1:], c.opts.Auth.RootCA) {
			onPath[fmt.Sprintf("%x", sha256.Sum256(cert.Raw))] = cert
		}
	}
	seen := make(map[issuerID]bool)
	for i, spec := range c.Revocation.CRLs {
		if err := spec.Validate(c.cluster, c.Interface.Mode); err != nil {
			return nil, fmt.Errorf("revocation.crls[%d]: %w", i, err)
		}
		ca, required := onPath[spec.Issuer]
		if required {
			if spec.IssuerFile != "" || spec.Via == "mesh" {
				return nil, fmt.Errorf("CRL for %s requires a host URL and the CA from the local chain", ca.Subject)
			}
		} else {
			if spec.IssuerFile == "" {
				return nil, fmt.Errorf("revocation.crls[%d]: unknown issuer, supply issuer_file for an additional CA", i)
			}
			var err error
			ca, err = readCertificate(c.resolve(spec.IssuerFile))
			if err != nil {
				return nil, err
			}
			if fmt.Sprintf("%x", sha256.Sum256(ca.Raw)) != spec.Issuer {
				return nil, fmt.Errorf("%s: CRL issuer fingerprint mismatch", spec.IssuerFile)
			}
		}
		id := issuerOf(ca)
		if seen[id] || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
			return nil, fmt.Errorf("duplicate or invalid CRL signing CA %s", ca.Subject)
		}
		seen[id] = true
		minimum, ok := new(big.Int).SetString(cmp.Or(spec.MinNumber, "0"), 10)
		if !ok || minimum.Sign() < 0 {
			return nil, fmt.Errorf("revocation.crls[%d]: invalid min_number", i)
		}
		spec.Via = cmp.Or(spec.Via, "host")
		cache := filepath.Join(c.Revocation.CacheDir, fmt.Sprintf("%x.der", sha256.Sum256([]byte(id.subject+id.key))))
		s := &crlSource{CRLSource: spec, ca: ca, cache: cache, minimum: minimum}
		r.sources = append(r.sources, s)
	}
	client := pkihttp.NewClient(c.hostDialer().DialContext)
	defer client.CloseIdleConnections()
	for _, s := range r.sources {
		if err := s.restoreCache(); err != nil {
			return nil, fmt.Errorf("CRL cache %s: %w", s.cache, err)
		}
		state := s.status().State
		if check {
			if state != "valid" {
				c.logger.Printf("CRL %s: %s; remote download required", s.ca.Subject, state)
			}
			continue
		}
		if state == "valid" || onPath[s.Issuer] == nil {
			r.initialPoll = append(r.initialPoll, s)
			continue
		}
		data, err := pkihttp.FetchCRL(ctx, client, s.URL)
		if err == nil {
			err = s.install(data, false)
		}
		if err != nil {
			return nil, fmt.Errorf("initial CRL for %s (%s): %w", s.ca.Subject, s.URL, err)
		}
	}
	r.publish()
	return r, nil
}

// restoreCache preserves the last signed number even when its time window has elapsed.
func (s *crlSource) restoreCache() error {
	data, err := os.ReadFile(s.cache)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.install(data, true); err != nil {
		return err
	}
	info, err := os.Stat(s.cache)
	if err == nil {
		s.accepted = info.ModTime()
	}
	return err
}

func (s *crlSource) status() localapi.CRLStatus {
	status := localapi.CRLStatus{
		Issuer: s.Issuer, URL: s.URL, Via: s.Via, State: "awaiting",
		LastError: s.lastError, Pending: s.pending, Accepted: s.accepted,
	}
	if list := s.current; list != nil {
		status.Number = list.Number.String()
		status.NextUpdate = list.NextUpdate
		status.Entries = len(s.policy.serials)
		if list.Number.Cmp(s.minimum) >= 0 {
			if time.Now().Before(list.NextUpdate) {
				status.State = "valid"
			} else {
				status.State = "expired"
			}
		}
	}
	return status
}

func (s *crlSource) install(data []byte, restore bool) error {
	list := s.current
	if list == nil || !bytes.Equal(data, list.Raw) {
		var err error
		list, err = pki.ParseCRLUpdate(data, s.ca, s.current)
		if err != nil {
			return err
		}
	}
	now := time.Now()
	if list.ThisUpdate.After(now) || !restore && !now.Before(list.NextUpdate) {
		return errors.New("invalid CRL update window")
	}
	if !restore && list.Number.Cmp(s.minimum) < 0 {
		return fmt.Errorf("CRL %s below configured minimum %s", list.Number, s.minimum)
	}
	if s.current != nil && bytes.Equal(list.Raw, s.current.Raw) {
		return nil
	}
	serials := make(map[string]bool, len(list.RevokedCertificateEntries))
	for _, entry := range list.RevokedCertificateEntries {
		serials[entry.SerialNumber.String()] = true
	}
	if !restore {
		name, err := stageSnapshot(s.cache, list.Raw)
		if err != nil {
			return err
		}
		if err := os.Rename(name, s.cache); err != nil {
			_ = os.Remove(name)
			return err
		}
	}
	var until time.Time
	if list.Number.Cmp(s.minimum) >= 0 {
		until = list.NextUpdate
	}
	if s.policy == nil || !s.policy.until.Equal(until) || !maps.Equal(s.policy.serials, serials) {
		s.policy = &issuerPolicy{serials: serials, until: until}
	}
	s.current, s.accepted = list, now
	return nil
}

// stageSnapshot writes a complete replacement alongside its destination. The caller
// renames it to commit or removes it on failure.
func stageSnapshot(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".nebula-*")
	if err != nil {
		return "", err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
