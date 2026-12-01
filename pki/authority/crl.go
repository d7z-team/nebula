package authority

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	bolt "go.etcd.io/bbolt"
)

func parseCertificateSerial(input string) (*big.Int, error) {
	// A 160-bit certificate serial fits in 49 decimal digits.
	if len(input) <= 49 {
		if n, ok := new(big.Int).SetString(input, 10); ok && n.Sign() > 0 && n.BitLen() <= 160 {
			return n, nil
		}
	}
	return nil, errors.New("invalid decimal certificate serial")
}

// publishCRL uses the new CA key for its first CRL and resolves existing signers on demand.
func (store *issuerStore) publishCRL(id string, signer crypto.Signer, serials ...string) (string, error) {
	tx := store.tx
	a, err := read[authority](tx, authorities, id)
	if err != nil {
		return "", err
	}
	if len(a.CRL) > pki.MaxCRLBytes {
		return "", pki.ErrCRLTooLarge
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
		n, err := parseCertificateSerial(serial)
		if err != nil {
			return "", err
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
	if len(a.CRL) > cmp.Or(store.crlLimit, pki.MaxCRLBytes) {
		return "", pki.ErrCRLTooLarge
	}
	if err := put(tx, authorities, id, a); err != nil {
		return "", err
	}
	return next.Number.String(), nil
}

func (ws *Workspace) maintainCRLs() {
	client := pkihttp.NewClient(nil)
	defer client.CloseIdleConnections()
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	cache := make(map[string]pkihttp.CRLCache)
	for ws.ctx.Err() == nil {
		ws.refreshCRLs(client, cache)
		select {
		case <-ws.ctx.Done():
			return
		case <-ws.refresh:
		case <-ticker.C:
		}
	}
}

func (ws *Workspace) requestCRLRefresh() {
	select {
	case ws.refresh <- struct{}{}:
	default:
	}
}

func (ws *Workspace) refreshCRLs(client *http.Client, cache map[string]pkihttp.CRLCache) {
	var ids []string
	type source struct {
		url  string
		next time.Time
	}
	external := make(map[string]source)
	err := ws.db.View(func(tx *bolt.Tx) error {
		store := ws.issuers(tx)
		return tx.Bucket([]byte(authorities)).ForEach(func(k, _ []byte) error {
			a, err := store.get(string(k))
			if err != nil {
				return err
			}
			if a.Archived {
				return nil
			}
			if tx.Bucket([]byte(signers)).Get(k) == nil {
				if a.crlURL != "" {
					external[string(k)] = source{a.crlURL, a.list.NextUpdate}
				}
				return nil
			}
			list := a.list
			if time.Until(list.NextUpdate) <= 7*24*time.Hour {
				ids = append(ids, string(k))
			}
			return nil
		})
	})
	if err != nil {
		slog.Warn("scan published CRLs", "error", err)
		return
	}
	for _, id := range ids {
		err := ws.db.Update(func(tx *bolt.Tx) error {
			s := ws.issuers(tx)
			a, err := s.get(id)
			if err != nil {
				return err
			}
			if a.Archived || pending(tx, "ca", id) || time.Until(a.list.NextUpdate) > 7*24*time.Hour {
				return nil
			}
			_, err = s.publishCRL(id, nil)
			return err
		})
		if err != nil {
			slog.Warn("refresh published CRL", "issuer", id, "error", err)
		}
	}

	for id := range cache {
		if _, ok := external[id]; !ok {
			delete(cache, id)
		}
	}
	for id, src := range external {
		if ws.ctx.Err() != nil {
			return
		}
		data, next, err := pkihttp.DownloadCRL(ws.ctx, client, src.url, cache[id], src.next)
		if err == nil && data != nil {
			err = ws.db.Update(func(tx *bolt.Tx) error {
				a, err := ws.issuers(tx).get(id)
				if err != nil {
					return err
				}
				if a.crlURL != src.url || a.Archived || tx.Bucket([]byte(signers)).Get([]byte(id)) != nil {
					return nil
				}
				return a.acceptCRL(tx, id, data)
			})
		}
		if err == nil {
			cache[id] = next
		} else if ws.ctx.Err() == nil {
			slog.Warn("sync external CRL", "issuer", id, "error", err)
		}
	}
}

func (a authority) acceptCRL(tx *bolt.Tx, id string, data []byte) error {
	cert, err := x509.ParseCertificate(a.Cert)
	if err != nil {
		return err
	}
	prev, err := x509.ParseRevocationList(a.CRL)
	if err != nil {
		return err
	}
	list, err := pki.ParseCRLUpdate(data, cert, prev)
	if err != nil {
		return err
	}
	now := time.Now()
	if list.ThisUpdate.After(now) || !now.Before(list.NextUpdate) {
		return errors.New("CRL outside update window")
	}
	if !bytes.Equal(prev.Raw, list.Raw) {
		a.CRL = list.Raw
		if err = put(tx, authorities, id, a); err != nil {
			return err
		}
	}
	waiting, err := pendingDecisions(tx)
	if err != nil {
		return err
	}
	var revoked map[string]time.Time
	for _, w := range waiting {
		if len(w.External[id]) == 0 {
			continue
		}
		if revoked == nil {
			revoked = revocationTimes(list)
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
