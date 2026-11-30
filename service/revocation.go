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
	"slices"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"
)

// PKIX scopes a CRL to its issuer name and signing key, including CA renewals.
type issuerID struct{ subject, key string }

func issuerOf(c *x509.Certificate) issuerID {
	return issuerID{string(c.RawSubject), string(c.RawSubjectPublicKeyInfo)}
}

type denyList struct {
	peers        map[waysplice.PeerID]bool
	certificates map[string]bool
	issuers      map[issuerID]*issuerPolicy
}

type issuerPolicy struct {
	serials map[string]bool
	until   time.Time
}

type revocations struct {
	renewal     map[string]string
	dryRun      bool
	offline     bool
	manual      denyList
	sources     []*crlSource
	initialPoll []*crlSource
	active      atomic.Pointer[denyList]
}

func (r *revocations) check(ctx context.Context, check waysplice.ChainCheck) (time.Time, error) {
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
		if i+1 == len(check.Chain) || r.offline {
			continue
		}
		issuer := check.Chain[i+1]
		policy, managed := list.issuers[issuerOf(issuer)]
		if !managed {
			return time.Time{}, fmt.Errorf("unconfigured CRL issuer %s", issuer.Subject)
		}
		if policy != nil && policy.serials[cert.SerialNumber.String()] {
			return time.Time{}, fmt.Errorf("revoked certificate %s serial %s", cert.Issuer, cert.SerialNumber)
		}
		if r.dryRun {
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
	list := denyList{peers: make(map[waysplice.PeerID]bool), certificates: make(map[string]bool)}
	for _, peer := range c.Revocation.DenyPeers {
		if peer == (waysplice.PeerID{}) {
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
	onPath       bool
	Issuer, URL  string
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

// configureIssuers resolves revocation and renewal endpoints from the installed credentials.
func (r *revocations) configureIssuers(c *config) error {
	chain, err := pki.ParseChain(c.opts.Auth.Certificates.Grant)
	if err != nil {
		return err
	}
	issuers := make(map[string]*x509.Certificate)
	for _, ca := range append(chain[1:], c.opts.Auth.RootCA) {
		issuers[pkihttp.Fingerprint(ca.Raw)] = ca
	}
	for fingerprint, rule := range c.issuerRules {
		_, onPath := issuers[fingerprint]
		if rule.Certificate == "" {
			if !onPath {
				return fmt.Errorf("unknown PKI issuer %s", fingerprint)
			}
			continue
		}
		ca, err := readCertificate(c.resolve(rule.Certificate))
		if err != nil {
			return err
		}
		if onPath || fingerprint != pkihttp.Fingerprint(ca.Raw) {
			return fmt.Errorf("%s: unexpected issuer certificate", rule.Certificate)
		}
		issuers[fingerprint] = ca
	}
	renewalRoles := map[string]string{
		pkihttp.Fingerprint(c.opts.Auth.RootCA.Raw): pkihttp.Identity,
		pkihttp.Fingerprint(chain[1].Raw):           pkihttp.Grant,
	}
	r.renewal = make(map[string]string)
	seen := make(map[issuerID]bool)
	for _, fingerprint := range slices.Sorted(maps.Keys(issuers)) {
		ca, rule := issuers[fingerprint], c.issuerRules[fingerprint]
		base := c.PKI.Service
		if rule.Service != nil {
			base = *rule.Service
		}
		if base == "" {
			return fmt.Errorf("no CRL service for %s", ca.Subject)
		}
		if err := pkihttp.ValidateServiceURL(base); err != nil {
			return fmt.Errorf("issuer %s: %w", ca.Subject, err)
		}
		id := issuerOf(ca)
		if seen[id] || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
			return fmt.Errorf("duplicate or invalid CRL signing CA %s", ca.Subject)
		}
		seen[id] = true
		minimum, ok := new(big.Int).SetString(cmp.Or(rule.MinNumber, "0"), 10)
		if !ok || minimum.Sign() < 0 {
			return fmt.Errorf("%s: invalid CRL minimum", ca.Subject)
		}
		cache := filepath.Join(c.Revocation.CacheDir, fmt.Sprintf("%x.der", sha256.Sum256([]byte(id.subject+id.key))))
		r.sources = append(r.sources, &crlSource{Issuer: fingerprint, URL: pkihttp.CRLURL(base, fingerprint), ca: ca, onPath: rule.Certificate == "", cache: cache, minimum: minimum})
		if role := renewalRoles[fingerprint]; role != "" && slices.Contains(c.PKI.Renew, role) {
			r.renewal[role] = base
		}
	}
	for _, role := range c.PKI.Renew {
		if r.renewal[role] == "" {
			return fmt.Errorf("pki.renew: %q requires a known role and certificate service", role)
		}
	}
	return nil
}

func (c *config) openRevocations(ctx context.Context, check bool) (*revocations, error) {
	r := &revocations{dryRun: check, offline: c.Revocation.Mode == deploycfg.CRLOffline}
	if err := r.loadManual(c.settings); err != nil {
		return nil, err
	}
	if c.Revocation.Interval <= 0 {
		return nil, errors.New("revocation.interval must be positive")
	}
	switch c.Revocation.Mode {
	case deploycfg.CRLOffline:
		if c.PKI.Service != "" || c.PKI.IssuersFile != "" || len(c.PKI.Renew) > 0 {
			return nil, errors.New("offline revocation mode conflicts with online PKI settings")
		}
		r.publish()
		return r, nil
	case "", deploycfg.CRLRequired:
	default:
		return nil, fmt.Errorf("unknown revocation.mode %q", c.Revocation.Mode)
	}
	if err := r.configureIssuers(c); err != nil {
		return nil, err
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
		if state == "valid" || !s.onPath {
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
	f, err := os.Open(s.cache)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	data, err := pkihttp.ReadCRL(f, info.Size())
	if err != nil {
		return err
	}
	if err := s.install(data, true); err != nil {
		return err
	}
	s.accepted = info.ModTime()
	return nil
}

func (s *crlSource) status() localapi.CRLStatus {
	status := localapi.CRLStatus{
		Issuer: s.Issuer, URL: s.URL, State: "awaiting",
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
		if err := atomicfile.Write(s.cache, list.Raw); err != nil {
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
