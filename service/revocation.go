package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/waysplice"
)

type denyList struct {
	peers        map[waysplice.PeerID]bool
	certificates map[string]bool
}

type trustPolicy struct {
	active atomic.Pointer[denyList]
}

func (r *trustPolicy) check(ctx context.Context, check waysplice.ChainCheck) (time.Time, error) {
	list := r.active.Load()
	if list.peers[check.Member] {
		return time.Time{}, fmt.Errorf("blocked peer %s", check.Member)
	}
	for _, cert := range check.Chain {
		if list.certificates[string(cert.Raw)] {
			return time.Time{}, fmt.Errorf("blocked certificate %s serial %s", cert.Issuer, cert.SerialNumber)
		}
	}
	return time.Time{}, ctx.Err()
}

func (r *trustPolicy) load(c *settings) (bool, error) {
	list := denyList{peers: make(map[waysplice.PeerID]bool), certificates: make(map[string]bool)}
	for _, peer := range c.Trust.DenyPeers {
		if peer == (waysplice.PeerID{}) {
			return false, errors.New("trust.deny_peers: empty PeerID")
		}
		list.peers[peer] = true
	}
	for _, name := range c.Trust.DenyCertificates {
		cert, err := readCertificate(c.resolve(name))
		if err != nil {
			return false, fmt.Errorf("trust.deny_certificates: %w", err)
		}
		list.certificates[string(cert.Raw)] = true
	}
	old := r.active.Load()
	if old != nil && maps.Equal(old.peers, list.peers) && maps.Equal(old.certificates, list.certificates) {
		return false, nil
	}
	r.active.Store(&list)
	return true, nil
}
