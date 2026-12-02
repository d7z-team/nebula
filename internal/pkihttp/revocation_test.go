package pkihttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestCRLResponseCache(t *testing.T) {
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)})
	require.NoError(t, err)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, ca, key)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, control, age    string
		expires               bool
		requests, conditional int32
	}{
		{"fresh", "private, max-age=120", "2", false, 1, 0},
		{"aged", "max-age=120", "150", false, 2, 1},
		{"expires", "", "", true, 1, 0},
		{"revalidate", "no-cache, max-age=120", "", false, 2, 1},
		{"transient", "no-store", "", false, 2, 0},
		{"quoted extension", `x-note="before, max-age=60, after"`, "", false, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits, conditional atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Cache-Control", tc.control)
				w.Header().Set("Etag", `"2"`)
				if tc.age != "" {
					w.Header().Set("Age", tc.age)
				}
				if tc.expires {
					w.Header().Set("Expires", now.Add(time.Minute).Format(http.TimeFormat))
				}
				if r.Header.Get("If-None-Match") == `"2"` {
					conditional.Add(1)
					w.Header().Set("Cache-Control", "max-age=300")
					w.Header().Set("Age", "0")
					w.WriteHeader(304)
					return
				}
				_, _ = w.Write(der)
			}))
			defer server.Close()
			v := NewVerifier(server.Client())
			chain := []*x509.Certificate{{SerialNumber: big.NewInt(5), CRLDistributionPoints: []string{server.URL}}, ca}
			for range 2 {
				_, err := v.Check(t.Context(), chain, false)
				require.NoError(t, err)
			}
			require.Equal(t, tc.requests, hits.Load())
			require.Equal(t, tc.conditional, conditional.Load())
			if tc.conditional > 0 {
				_, err := v.Check(t.Context(), chain, false)
				require.NoError(t, err)
				require.Equal(t, tc.requests, hits.Load())
			}
		})
	}
	slow := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer slow.Close()
	var fallbackHits atomic.Int32
	fallback := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fallbackHits.Add(1); _, _ = w.Write(der) }))
	defer fallback.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	timed := NewVerifier(fallback.Client())
	_, err = timed.Check(ctx, []*x509.Certificate{{SerialNumber: big.NewInt(1), CRLDistributionPoints: []string{slow.URL, fallback.URL}}, ca}, false)
	require.NoError(t, err, "a stalled mirror must leave time for the recovery endpoint")
	require.EqualValues(t, 1, fallbackHits.Load())
	var downloads, revalidated atomic.Int32
	mirrors := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		if r.Header.Get("Cache-Control") == "no-cache" {
			revalidated.Add(1)
		}
		w.Header().Set("Cache-Control", "max-age=90")
		_, _ = w.Write(der)
	}))
	defer mirrors.Close()
	verifier := NewVerifier(mirrors.Client())
	for _, path := range []string{"/old", "/new", "/old", "/new"} {
		_, err := verifier.Check(t.Context(), []*x509.Certificate{{SerialNumber: big.NewInt(1), CRLDistributionPoints: []string{mirrors.URL + path}}, ca}, false)
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, downloads.Load())
	require.Zero(t, revalidated.Load())
	verifier.Recheck()
	_, err = verifier.Check(t.Context(), []*x509.Certificate{{SerialNumber: big.NewInt(1), CRLDistributionPoints: []string{mirrors.URL + "/old"}}, ca}, false)
	require.NoError(t, err)
	require.EqualValues(t, 1, revalidated.Load())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Empty(t, r.Header.Get("If-None-Match"))
		require.Equal(t, "no-cache", r.Header.Get("Cache-Control"))
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	cache := CRLCache{url: server.URL, header: http.Header{"Etag": {`"2"`}}, fresh: now.Add(time.Hour)}
	_, _, err = DownloadCRL(t.Context(), server.Client(), server.URL, cache, now.Add(-time.Minute))
	require.ErrorContains(t, err, "unexpected CRL 304")
}

func TestChaosConcurrentCRLRecovery(t *testing.T) {
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)})
	require.NoError(t, err)
	serial := big.NewInt(9)
	var published atomic.Pointer[[]byte]
	publish := func(n int64, revoked bool) {
		list := &x509.RevocationList{Number: big.NewInt(n), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
		if revoked {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: serial, RevocationTime: now}}
		}
		der, e := x509.CreateRevocationList(rand.Reader, list, ca, key)
		require.NoError(t, e)
		published.Store(&der)
	}
	publish(5, false)
	var hits atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
		}
		if der := published.Load(); der != nil {
			if hits.Load() > 1 {
				w.Header().Set("Cache-Control", "no-store")
			} else {
				w.Header().Set("Cache-Control", "max-age=60")
			}
			_, _ = w.Write(*der)
		} else {
			w.WriteHeader(503)
		}
	}))
	defer server.Close()
	v := NewVerifier(server.Client())
	chain := []*x509.Certificate{{SerialNumber: serial, CRLDistributionPoints: []string{server.URL}}, ca}
	results := make(chan error, 16)
	for range 16 {
		go func() { _, e := v.Check(t.Context(), chain, false); results <- e }()
	}
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = v.Check(ctx, chain, false)
	require.ErrorIs(t, err, context.Canceled)
	close(release)
	for range 16 {
		require.NoError(t, <-results)
	}
	require.EqualValues(t, 1, hits.Load())
	v.Recheck()
	published.Store(nil)
	_, err = v.Check(t.Context(), chain, false)
	require.Error(t, err)
	_, err = v.Check(t.Context(), chain, true)
	require.NoError(t, err)
	publish(4, false)
	_, err = v.Check(t.Context(), chain, false)
	require.ErrorContains(t, err, "rollback")
	// Account for another live issuer's serial index without allocating 64 MiB.
	other := &issuerState{validUntil: ca.NotAfter, list: &cachedList{size: 64 << 20}}
	v.issuers[[32]byte{}] = other
	publish(6, true)
	_, err = v.Check(t.Context(), chain, false)
	require.ErrorIs(t, err, errCapacity)
	publish(5, false)
	_, err = v.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, errCapacity)
	other.validUntil = now
	publish(6, true)
	_, err = v.Check(t.Context(), chain, false)
	require.ErrorIs(t, err, ErrRevoked)
	published.Store(nil)
	chain[0].CRLDistributionPoints = nil
	_, err = v.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked)
}

func TestCRLReadLimits(t *testing.T) {
	_, err := readCRL(bytes.NewReader(make([]byte, pki.MaxCRLBytes+1)), -1)
	require.ErrorIs(t, err, pki.ErrCRLTooLarge)
}
