package authority

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"reflect"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	bolt "go.etcd.io/bbolt"
)

type challengeSet struct {
	nextSweep time.Time
	mu        sync.Mutex
	tokens    map[string]time.Time
}

func (c *challengeSet) issue() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tokens == nil {
		c.tokens = make(map[string]time.Time)
	}
	now := time.Now()
	if len(c.tokens) >= 4096 {
		if now.Before(c.nextSweep) {
			return "", false
		}
		c.nextSweep = now.Add(time.Second)
		for token, end := range c.tokens {
			if !end.After(now) {
				delete(c.tokens, token)
			}
		}
		if len(c.tokens) >= 4096 {
			return "", false
		}
	}
	token := rand.Text()
	c.tokens[token] = now.Add(2 * time.Minute)
	return token, true
}

func (c *challengeSet) consume(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := c.tokens[token]
	delete(c.tokens, token)
	return time.Now().Before(end)
}

// CertificateHandler serves signed renewals and CRLs over mesh HTTP or external HTTPS.
// A mesh forwarding backend must terminate on the same host's loopback interface.
func (ws *Workspace) CertificateHandler() http.Handler {
	ws.online.Do(func() { ws.workers.Go(ws.maintainCRLs) })
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/challenge", func(w http.ResponseWriter, _ *http.Request) {
		token, ok := ws.challenges.issue()
		if !ok {
			http.Error(w, "challenge capacity reached", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, token)
	})
	mux.HandleFunc("POST /v1/renew/{role}", func(w http.ResponseWriter, r *http.Request) {
		role := r.PathValue("role")
		if role != pkihttp.Identity && role != pkihttp.Grant {
			http.NotFound(w, r)
			return
		}
		var req pkihttp.Request
		if err := decodeJSON(w, r, pkihttp.MaxMessage, &req); err != nil {
			http.Error(w, "invalid renewal request", http.StatusBadRequest)
			return
		}
		csr, b, err := req.Verify(role)
		if err != nil || !ws.challenges.consume(b.Challenge) {
			http.Error(w, "invalid proof or challenge", http.StatusForbidden)
			return
		}
		var data []byte
		err = ws.db.Update(func(tx *bolt.Tx) error {
			var err error
			data, err = ws.issuers(tx).renew(csr, b, req.Node)
			return err
		})
		if err != nil {
			var locked lockedIssuer
			if errors.As(err, &locked) {
				http.Error(w, "signing key locked", http.StatusServiceUnavailable)
			} else {
				http.Error(w, "renewal denied", http.StatusForbidden)
			}
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("GET /v1/crls/{fingerprint}", func(w http.ResponseWriter, r *http.Request) {
		var list []byte
		err := ws.db.View(func(tx *bolt.Tx) error {
			id := tx.Bucket([]byte(fingerprints)).Get([]byte(r.PathValue("fingerprint")))
			if id == nil || tx.Bucket([]byte(signers)).Get(id) == nil {
				return errors.New("unpublished CRL")
			}
			a, err := read[authority](tx, authorities, string(id))
			if err != nil {
				return err
			}
			list = a.CRL
			return nil
		})
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=60, must-revalidate")
		w.Header().Set("ETag", `"`+pkihttp.Fingerprint(list)+`"`)
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.ServeContent(w, r, "list.crl", time.Time{}, bytes.NewReader(list))
	})
	return mux
}

// Only a successful automatic renewal marks the previous version for lost-response recovery.
func (s *issuerStore) renew(csr *x509.CertificateRequest, b pkihttp.Binding, nodeDER []byte) ([]byte, error) {
	peer, err := pki.NewPeerID(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	var cluster string
	if b.Role == pkihttp.Grant {
		cluster = string(s.tx.Bucket([]byte(fingerprints)).Get([]byte(hex.EncodeToString(b.Authority))))
		if cluster == "" {
			return nil, errors.New("unknown cluster authority")
		}
		a, err := s.get(cluster)
		if err != nil {
			return nil, err
		}
		if a.Parent != "root" {
			return nil, errors.New("expected cluster authority")
		}
	}
	m, err := readMember(s.tx, peer.String(), cluster)
	if err != nil {
		return nil, err
	}
	id, chain, err := s.verifyIdentity(m.IdentityIssuer, nodeDER, false)
	if err != nil || id != peer {
		return nil, errors.New("invalid renewal identity")
	}
	now := time.Now().UTC().Truncate(time.Second)
	policy := m.IdentityRenewal
	if b.Role == pkihttp.Grant {
		policy = m.GrantRenewal
	}
	if !policy.Enabled || policy.Until != nil && !policy.Until.After(now) {
		return nil, errors.New("automatic renewal not authorized")
	}

	history, issuer := m.Identities, m.IdentityIssuer
	domain := s.loaded["root"].cert
	var identity pki.Identity
	if b.Role == pkihttp.Grant {
		grant, err := m.verifyMembershipGrant(s, peer)
		if err != nil {
			return nil, err
		}
		history, issuer = m.Grants, m.Issuer
		chain, identity = grant.chain, grant.identity
		domain = chain[len(chain)-2]
	} else {
		if m.IdentityArchived || pending(s.tx, "identity", peer.String()) {
			return nil, errors.New("inactive identity")
		}
		if !bytes.Equal(nodeDER, m.Node) {
			if _, chain, err = s.verifyIdentity(m.IdentityIssuer, m.Node, false); err != nil {
				return nil, err
			}
		}
	}
	if !bytes.Equal(b.Authority, pkihttp.Digest(domain.Raw)) {
		return nil, errors.New("issuer mismatch")
	}
	if s.tx.Bucket([]byte(signers)).Get([]byte(issuer)) == nil {
		return nil, errors.New("renewal is managed by an external issuer")
	}
	current := chain[0]
	if !bytes.Equal(b.Target, pkihttp.Digest(current.Raw)) {
		if len(history) == 0 {
			return nil, errors.New("unknown previous version")
		}
		last := history[len(history)-1]
		if !last.OnlineSuccessor || last.Issuer != issuer || !now.Before(last.Until) || !bytes.Equal(b.Target, pkihttp.Digest(last.DER)) {
			return nil, errors.New("superseded version")
		}
		if _, revoked := s.loaded[issuer].revokedAt[last.Serial]; revoked {
			return nil, errors.New("previous version revoked")
		}
		return issuedChainPEM(chain), nil
	}
	if now.Before(pkihttp.WindowStart(current)) {
		return issuedChainPEM(chain), nil
	}
	ca := pki.Issuer{Chain: chain[1:], CRLURLs: s.loaded[issuer].crlURLs}
	end := now.Add(current.NotAfter.Sub(current.NotBefore))
	if policy.Until != nil && policy.Until.Before(end) {
		end = *policy.Until
	}
	end, err = expiry(now, end, nil, ca.Chain)
	if err != nil {
		return nil, err
	}
	if !end.After(current.NotAfter) {
		return issuedChainPEM(chain), nil
	}
	ca.Signer, err = s.signer(issuer)
	if err != nil {
		return nil, err
	}
	prev := recordLeafVersion(issuer, current)
	prev.OnlineSuccessor = true
	var next *x509.Certificate
	if b.Role == pkihttp.Identity {
		next, err = ca.IssueNode(csr, peer, now, end)
	} else {
		next, err = ca.IssueGrant(csr, pki.Enrollment{
			Name: current.Subject.CommonName, PublicKeyHash: peer,
			Scope: identity.Scope, IPv4: identity.IPv4, IPv6: identity.IPv6, NotBefore: now, NotAfter: end,
		})
	}
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(next.Subject.Names, current.Subject.Names) {
		return nil, errors.New("issuer cannot preserve the registered subject")
	}
	if b.Role == pkihttp.Identity {
		m.Identities, m.Node = append(m.Identities, prev), next.Raw
		err = put(s.tx, identities, peer.String(), m.nodeIdentity)
	} else {
		m.Grants, m.Grant = append(m.Grants, prev), next.Raw
		err = m.saveMembership(s.tx, peer.String())
	}
	if err != nil {
		return nil, err
	}
	chain[0] = next
	return issuedChainPEM(chain), nil
}
