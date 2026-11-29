package admin

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/nebula/pki/authority"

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
	require.True(t, strings.HasPrefix(endpoints["nebula-tls issuer"], "https://"))
	client := transport.Client()
	for label, status := range map[string]int{"nebula-tls issuer": http.StatusNotFound, "nebula-tls admin": http.StatusOK} {
		res, err := client.Get(endpoints[label] + "/api/workspace")
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, status, res.StatusCode, label)
	}
	res, err := client.Get(endpoints["nebula-tls admin"] + "/api/listener")
	require.NoError(t, err)
	defer res.Body.Close()
	var listener string
	require.NoError(t, json.NewDecoder(res.Body).Decode(&listener))
	require.Equal(t, endpoints["nebula-tls issuer"], listener)
}

func TestIssuerOnlyStartupUnlock(t *testing.T) {
	dir := t.TempDir()
	opts := Options{Dir: filepath.Join(dir, "workspace"), Listen: "off", IssuerListen: "127.0.0.1:0", UnlockFiles: map[string]string{"root": filepath.Join(dir, "root-pass")}}
	ws, err := authority.Open(opts.Dir)
	require.NoError(t, err)
	res := httptest.NewRecorder()
	ws.ManagementHandler().ServeHTTP(res, httptest.NewRequest("POST", "/api/issuers", strings.NewReader(`{"ID":"root","Password":"test-secret"}`)))
	require.Equal(t, 201, res.Code)
	require.NoError(t, ws.Close())
	require.NoError(t, os.WriteFile(opts.UnlockFiles["root"], []byte("wrong"), 0o600))
	require.ErrorContains(t, Run(t.Context(), opts, io.Discard), "unlock root")
	require.NoError(t, os.WriteFile(opts.UnlockFiles["root"], []byte("test-secret\r\n"), 0o600))
	endpoints := startAdmin(t, opts)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(endpoints["nebula-tls issuer"]+"/v1/challenge", "application/json", nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}
