package admin

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki/authority"

	"github.com/stretchr/testify/require"
)

func startAdmin(t *testing.T, opts Options) map[string]string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := Run(ctx, opts, w)
		_ = w.CloseWithError(err)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, r.Close())
		require.ErrorIs(t, <-done, context.Canceled)
	})
	count := 1
	if opts.Listen != "off" {
		count++
	}
	if opts.Listen != "off" && opts.IssuerListen != "" {
		count++
	}
	endpoints := make(map[string]string, count)
	sc := bufio.NewScanner(r)
	for len(endpoints) < count && sc.Scan() {
		name, url, ok := strings.Cut(sc.Text(), ": ")
		require.True(t, ok)
		endpoints[name] = url
	}
	require.NoError(t, sc.Err())
	require.Len(t, endpoints, count)
	return endpoints
}

func TestIssuerListenerTLS(t *testing.T) {
	transport := httptest.NewTLSServer(nil)
	defer transport.Close()
	cert := transport.TLS.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	dir := t.TempDir()
	opts := Options{Dir: filepath.Join(dir, "keys"), Listen: "127.0.0.1:0", IssuerListen: "127.0.0.1:0", TLSCert: filepath.Join(dir, "https.pem"), TLSKey: filepath.Join(dir, "https.key")}
	require.NoError(t, os.WriteFile(opts.TLSCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600))
	require.NoError(t, os.WriteFile(opts.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	endpoints := startAdmin(t, opts)
	require.True(t, strings.HasPrefix(endpoints["waysplice issuer"], "https://"))
	client := transport.Client()
	for label, status := range map[string]int{"waysplice issuer": http.StatusNotFound, "waysplice admin": http.StatusUnauthorized} {
		res, err := client.Get(endpoints[label] + "/api/workspace")
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, status, res.StatusCode, label)
	}
	token, err := os.ReadFile(endpoints["waysplice token file"])
	require.NoError(t, err)
	for _, route := range []string{"/api/workspace", "/api/listener", "/api/issuers"} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", endpoints["waysplice admin"]+route, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer wrong")
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.Equal(t, 401, resp.StatusCode)
		require.NoError(t, resp.Body.Close())
	}
	req, err := http.NewRequestWithContext(t.Context(), "GET", endpoints["waysplice admin"]+"/api/listener", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var listener string
	require.NoError(t, json.NewDecoder(res.Body).Decode(&listener))
	require.Equal(t, endpoints["waysplice issuer"], listener)
}

func TestIssuerOnlyStartupUnlock(t *testing.T) {
	dir := t.TempDir()
	opts := Options{Dir: filepath.Join(dir, "workspace"), Listen: "off", IssuerListen: "127.0.0.1:0", UnlockFiles: map[string]string{"root": filepath.Join(dir, "root-pass")}}
	ws, err := authority.Open(opts.Dir)
	require.NoError(t, err)
	res := httptest.NewRecorder()
	token := [32]byte{1}
	req := httptest.NewRequest("POST", "/api/issuers", strings.NewReader(`{"ID":"root","Password":"test-secret"}`))
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %x", token))
	ws.ManagementHandler(token, "").ServeHTTP(res, req)
	require.Equal(t, 201, res.Code)
	require.NoError(t, ws.Close())
	require.NoError(t, os.WriteFile(opts.UnlockFiles["root"], []byte("wrong"), 0o600))
	require.ErrorContains(t, Run(t.Context(), opts, io.Discard), "unlock root")
	require.NoError(t, os.WriteFile(opts.UnlockFiles["root"], []byte("test-secret\r\n"), 0o600))
	endpoints := startAdmin(t, opts)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(endpoints["waysplice issuer"]+"/v1/challenge", "application/json", nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestAdminTokenRotates(t *testing.T) {
	opts := Options{Dir: filepath.Join(t.TempDir(), "workspace"), Listen: "127.0.0.1:0"}
	var previous string
	for _, name := range []string{"initial", "restart"} {
		t.Run(name, func(t *testing.T) {
			endpoints := startAdmin(t, opts)
			path := endpoints["waysplice token file"]
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			token := strings.TrimSpace(string(data))
			require.Len(t, token, 64)
			require.NotEqual(t, previous, token)
			if runtime.GOOS != "windows" {
				info, err := os.Stat(path)
				require.NoError(t, err)
				require.Zero(t, info.Mode().Perm()&0o077)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoints["waysplice admin"]+"/api/issuers", strings.NewReader(`{"ID":"root"}`))
			require.NoError(t, err)
			if previous != "" {
				req.Header.Set("Authorization", "Bearer "+previous)
			}
			res, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			require.NoError(t, res.Body.Close())
			require.Equal(t, 401, res.StatusCode)
			req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, endpoints["waysplice admin"]+"/api/workspace", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+token)
			res, err = http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			require.Equal(t, 200, res.StatusCode)
			var inv struct{ Issuers []json.RawMessage }
			require.NoError(t, json.NewDecoder(res.Body).Decode(&inv))
			require.Empty(t, inv.Issuers)
			previous = token
		})
	}
}
