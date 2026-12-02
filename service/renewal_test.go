package service

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func TestRenewalRecoveryStatus(t *testing.T) {
	dir := t.TempDir()
	host := demo.NewHost(1)
	root, cluster, err := demo.NewIssuers()
	require.NoError(t, err)
	opts, err := demo.NodeOptionsWithIssuers(root, cluster, host)
	require.NoError(t, err)
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	require.NoError(t, os.WriteFile(path, []byte("revocation: {required: false}\ninterface:\n  mode: none\n"), 0o600))
	c, err := loadConfig(path, Options{})
	require.NoError(t, err)
	node, revocations, err := c.prepare(t.Context(), true)
	require.NoError(t, err)
	defer node.Close()

	set := c.opts.Auth.Certificates
	job := renewalJob{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Identity}, path: c.PKI.Cert}
	job.schedule(set)
	originalSchedule := job.RenewalStatus
	for _, failure := range []struct {
		code  int
		state string
	}{{http.StatusServiceUnavailable, "retrying"}, {http.StatusForbidden, "needs_review"}} {
		err = job.finish(t.Context(), c, node, set, nil, &pkihttp.ResponseError{Code: failure.code})
		require.Error(t, err)
		require.Equal(t, failure.state, job.State)
	}
	csr, err := pki.CreateCSR(set.Node.PrivateKey.(crypto.Signer), pkix.Name{})
	require.NoError(t, err)
	next, err := root.IssueNode(csr, host.ID, job.leaf.NotBefore, job.leaf.NotAfter.Add(time.Minute))
	require.NoError(t, err)
	response := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.Raw})
	original, err := os.ReadFile(job.path)
	require.NoError(t, err)
	// A concurrent operator edit must survive a successful remote issuance.
	require.NoError(t, os.WriteFile(job.path, response, 0o600))
	require.ErrorContains(t, job.finish(t.Context(), c, node, set, response, nil), "changed on disk")
	require.Equal(t, "install_failed", job.State)
	require.NoError(t, os.WriteFile(job.path, original, 0o600))
	require.NoError(t, job.finish(t.Context(), c, node, set, response, nil))
	require.Equal(t, "scheduled", job.State)
	require.Empty(t, job.LastError)
	require.Equal(t, next.SerialNumber.String(), node.ControlStatus().NodeSerial)

	// Responses for the previous credentials can arrive after a manual reload.
	requested := c.opts.Auth.Certificates
	require.NoError(t, os.WriteFile(job.path, original, 0o600))
	report := c.reload(t.Context(), node, revocations)
	require.Contains(t, report.Applied, "credentials")
	for _, result := range []error{&pkihttp.ResponseError{Code: http.StatusForbidden}, nil} {
		require.NoError(t, job.finish(t.Context(), c, node, requested, response, result))
		require.Equal(t, originalSchedule, job.RenewalStatus)
	}
}

func TestRenewalEndpointConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.yml")
	require.NoError(t, os.WriteFile(path, []byte("pki:\n  renew:\n    identity:\n      - http://10.13.0.10:8080/\n      - https://identity.example/prefix/\n      - http://10.13.0.10:8080\n"), 0o600))
	cfg, err := readSettings(path)
	require.NoError(t, err)
	require.Equal(t, []string{"http://10.13.0.10:8080", "https://identity.example/prefix"}, cfg.PKI.Renew["identity"])
	require.NoError(t, os.WriteFile(path, []byte("pki: {renew: {identity: [http://10.13.0.10:8080]}}\n"), 0o600))
	_, err = readSettings(path)
	require.ErrorContains(t, err, "requires an HTTPS recovery service")
}
