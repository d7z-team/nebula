package pkihttp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

const ReviewInterval = 5 * time.Minute

var (
	ErrRevoked  = errors.New("certificate revoked")
	errCapacity = errors.New("CRL verifier capacity reached")
)

type CRLStatus struct {
	Issuer     string    `json:"issuer"`
	URL        string    `json:"url,omitempty"`
	State      string    `json:"state"`
	Number     string    `json:"number,omitempty"`
	Entries    int       `json:"entries"`
	Accepted   time.Time `json:"accepted,omitzero"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	Pending    bool      `json:"pending"`
}

type listVersion struct {
	issued time.Time
	number *big.Int
	hash   [32]byte
}

func (version listVersion) supersedes(old listVersion) bool {
	return version.number.Cmp(old.number) > 0 && !version.issued.Before(old.issued)
}

type cachedList struct {
	listVersion
	until   time.Time
	revoked map[string]bool
	size    int
}

func (list *cachedList) validAt(at time.Time) bool {
	return list != nil && !at.Before(list.issued) && at.Before(list.until)
}

type download struct {
	point    string
	canceled bool
	done     chan struct{}
	err      error
}

type issuerState struct {
	status     CRLStatus
	list       *cachedList
	responses  map[string]CRLCache
	validUntil time.Time
	unstored   *listVersion
	pending    *download
	used       time.Time
}

type Verifier struct {
	Client  *http.Client
	Changed chan struct{}
	mu      sync.Mutex
	issuers map[[32]byte]*issuerState
	slots   chan struct{}
}

func NewVerifier(client *http.Client) *Verifier {
	return &Verifier{Client: client, Changed: make(chan struct{}, 1), issuers: make(map[[32]byte]*issuerState), slots: make(chan struct{}, 8)}
}

func DistributionPoints(cert *x509.Certificate) []string {
	var points []string
	for _, point := range cert.CRLDistributionPoints {
		if pki.ValidCRLURL(point) {
			points = append(points, point)
		}
	}
	return points
}

func HasRecoveryPoint(cert *x509.Certificate) bool {
	return HasHTTPS(DistributionPoints(cert))
}

func HasHTTPS(urls []string) bool {
	return slices.ContainsFunc(urls, func(point string) bool { return strings.HasPrefix(point, "https://") && pki.ValidCRLURL(point) })
}

// Recheck requests validation of stored responses on explicit policy reload.
func (v *Verifier) Recheck() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.issuers {
		for point, entry := range s.responses {
			entry.fresh = time.Time{}
			s.responses[point] = entry
		}
	}
}

func (v *Verifier) Status() []CRLStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []CRLStatus
	for _, s := range v.issuers {
		status := s.status
		if status.State == "valid" && !time.Now().Before(status.NextUpdate) {
			status.State = "expired"
		}
		out = append(out, status)
	}
	slices.SortFunc(out, func(a, b CRLStatus) int { return strings.Compare(a.Issuer, b.Issuer) })
	return out
}

func (v *Verifier) Check(ctx context.Context, chain []*x509.Certificate, optional bool) (time.Time, error) {
	downloadCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var until time.Time
	for i := len(chain) - 2; i >= 0; i-- {
		cert, issuer := chain[i], chain[i+1]
		end, err := v.checkCertificate(downloadCtx, cert, issuer, optional)
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("%s serial %s: %w", issuer.Subject, cert.SerialNumber, err)
		}
		if !end.IsZero() && (until.IsZero() || end.Before(until)) {
			until = end
		}
	}
	return until, nil
}

func (v *Verifier) checkCertificate(ctx context.Context, cert, issuer *x509.Certificate, optional bool) (time.Time, error) {
	key := sha256.Sum256(bytes.Join([][]byte{issuer.RawSubject, issuer.RawSubjectPublicKeyInfo}, nil))
	serial := cert.SerialNumber.String()
	recorded := func() error {
		v.mu.Lock()
		defer v.mu.Unlock()
		if s := v.issuers[key]; s != nil {
			if s.list != nil && s.list.revoked[serial] {
				return ErrRevoked
			}
			if s.unstored != nil {
				return errCapacity
			}
		}
		return nil
	}
	if recorded() == ErrRevoked {
		return time.Time{}, ErrRevoked
	}
	var lastErr error
	points := DistributionPoints(cert)
	for i, point := range points {
		attempt, cancel := AttemptContext(ctx, len(points)-i)
		list, err := v.get(attempt, key, issuer, point)
		cancel()
		if err == nil {
			if list.revoked[serial] {
				return time.Time{}, ErrRevoked
			}
			end := time.Now().Add(ReviewInterval)
			if list.until.Before(end) {
				end = list.until
			}
			return end, nil
		}
		if errors.Is(err, errCapacity) {
			return time.Time{}, err
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	// A concurrent check may have learned a withdrawal while this request failed.
	if err := recorded(); err != nil {
		return time.Time{}, err
	}
	if optional {
		return time.Time{}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("missing HTTPS CRL distribution point")
	}
	return time.Time{}, lastErr
}

// Keep withdrawal decisions even when a response cannot be reused for admission.
func (v *Verifier) evictIdle(now time.Time) bool {
	var oldest *issuerState
	var key [32]byte
	for k, s := range v.issuers {
		if s.pending != nil || now.Before(s.validUntil) && (s.unstored != nil || s.list != nil && len(s.list.revoked) > 0) {
			continue
		}
		if oldest == nil || s.used.Before(oldest.used) {
			oldest, key = s, k
		}
	}
	if oldest == nil {
		return false
	}
	delete(v.issuers, key)
	return true
}

func (v *Verifier) get(ctx context.Context, key [32]byte, issuer *x509.Certificate, point string) (*cachedList, error) {
	for {
		v.mu.Lock()
		now := time.Now()
		s := v.issuers[key]
		if s == nil {
			if len(v.issuers) >= 128 && !v.evictIdle(now) {
				v.mu.Unlock()
				return nil, errCapacity
			}
			s = &issuerState{responses: make(map[string]CRLCache), status: CRLStatus{Issuer: Fingerprint(issuer.Raw)}}
			v.issuers[key] = s
		}
		s.used = now
		previous := s.list
		cache := s.responses[point]
		if issuer.NotAfter.After(s.validUntil) {
			s.validUntil = issuer.NotAfter
		}
		if s.unstored != nil {
			cache = CRLCache{}
		}
		if now.Before(cache.fresh) && previous.validAt(now) {
			s.status.State, s.status.URL, s.status.LastError = "valid", point, ""
			v.mu.Unlock()
			return previous, nil
		}
		if running := s.pending; running != nil {
			v.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-running.done:
			}
			if running.err != nil && running.point == point && !running.canceled {
				return nil, running.err
			}
			continue
		}
		call := &download{point: point, done: make(chan struct{})}
		s.pending = call
		if s.status.State == "" {
			s.status.State = "unknown"
		}
		s.status.Pending = true
		s.status.URL = point
		v.mu.Unlock()
		var list *cachedList
		var err error
		select {
		case v.slots <- struct{}{}:
			list, cache, err = v.fetch(ctx, issuer, point, previous, cache)
			<-v.slots
		case <-ctx.Done():
			err = ctx.Err()
		}
		v.mu.Lock()
		if err == nil {
			err = v.accept(s, point, list, cache)
		}
		if err != nil {
			list = nil
			s.status.State, s.status.LastError = "unknown", err.Error()
		}
		s.status.URL, s.status.Pending = point, false
		call.err, call.canceled = err, ctx.Err() != nil
		s.pending = nil
		close(call.done)
		v.mu.Unlock()
		return list, err
	}
}

// accept commits a verified list and its HTTP metadata together under v.mu.
func (v *Verifier) accept(s *issuerState, point string, list *cachedList, cache CRLCache) error {
	previous := s.list
	if floor := s.unstored; floor != nil && list.hash != floor.hash && !list.supersedes(*floor) {
		return errors.New("CRL rollback or conflicting number")
	}
	if previous == nil || list.size > previous.size {
		total := list.size
		now := time.Now()
		for key, other := range v.issuers {
			switch {
			case other == s:
			case other.pending == nil && !now.Before(other.validUntil):
				delete(v.issuers, key)
			case other.list != nil:
				total += other.list.size
			}
		}
		if total > 64<<20 {
			// Retain the signed version even when its serial index does not fit.
			version := list.listVersion
			first := s.unstored == nil
			s.unstored = &version
			if first {
				v.notifyChanged()
			}
			return errCapacity
		}
	}
	changed := previous != nil && list.hash != previous.hash
	if changed || previous == nil && len(list.revoked) > 0 || s.unstored != nil {
		v.notifyChanged()
	}
	s.unstored = nil
	if changed {
		clear(s.responses)
	}
	if cache.header == nil {
		delete(s.responses, point)
	} else {
		if _, exists := s.responses[point]; !exists && len(s.responses) >= 8 {
			clear(s.responses)
		}
		s.responses[point] = cache
	}
	s.list = list
	s.status.State, s.status.LastError, s.status.Accepted = "valid", "", time.Now()
	s.status.NextUpdate, s.status.Number, s.status.Entries = list.until, list.number.String(), len(list.revoked)
	return nil
}

func (v *Verifier) notifyChanged() {
	select {
	case v.Changed <- struct{}{}:
	default:
	}
}

func (v *Verifier) fetch(ctx context.Context, issuer *x509.Certificate, point string, previous *cachedList, cache CRLCache) (*cachedList, CRLCache, error) {
	var nextUpdate time.Time
	if previous.validAt(time.Now()) {
		nextUpdate = previous.until
	}
	der, cache, err := DownloadCRL(ctx, v.Client, point, cache, nextUpdate)
	if err != nil {
		return nil, CRLCache{}, err
	}
	now := time.Now()
	if der == nil {
		if !previous.validAt(now) {
			return nil, CRLCache{}, errors.New("CRL outside its signed validity window")
		}
		return previous, cache, nil
	}
	digest := sha256.Sum256(der)
	if previous.validAt(now) && previous.hash == digest {
		return previous, cache, nil
	}
	crl, err := pki.ParseFullCRL(der, issuer)
	if err != nil {
		return nil, CRLCache{}, err
	}
	now = time.Now()
	if crl.ThisUpdate.After(now) || !now.Before(crl.NextUpdate) {
		return nil, CRLCache{}, errors.New("CRL outside its signed validity window")
	}
	version := listVersion{issued: crl.ThisUpdate, number: crl.Number, hash: digest}
	if previous != nil && !version.supersedes(previous.listVersion) {
		return nil, CRLCache{}, errors.New("CRL rollback or conflicting number")
	}
	list := &cachedList{listVersion: version, until: crl.NextUpdate, revoked: make(map[string]bool, len(crl.RevokedCertificateEntries))}
	for _, entry := range crl.RevokedCertificateEntries {
		serial := entry.SerialNumber.String()
		list.revoked[serial] = true
		list.size += len(serial) + 64
	}
	if previous != nil {
		for serial := range previous.revoked {
			if !list.revoked[serial] {
				return nil, CRLCache{}, errors.New("full CRL omits recorded withdrawal")
			}
		}
	}
	return list, cache, nil
}
