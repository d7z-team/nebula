// Package testutil provides HTTPS fixtures for the node and signing service tests.
package testutil

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
)

var trustHTTPTest sync.Once

// HTTPS starts a server whose certificate is trusted by the test process.
func HTTPS(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	trustHTTPTest.Do(func() {
		t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",x509usefallbackroots=1")
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		x509.SetFallbackRoots(roots)
	})
	return server
}
