package authority

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"path/filepath"
	"testing"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestEncryptedCAKey(t *testing.T) {
	const password = "test passphrase"
	for _, alg := range []string{"ed25519", "ml-dsa-44"} {
		t.Run(alg, func(t *testing.T) {
			key, err := pki.GenerateKey(alg)
			require.NoError(t, err)
			cert := &x509.Certificate{PublicKey: key.Public()}
			data, err := marshalSigningKey(key, password)
			require.NoError(t, err)
			restored, stored, err := importSigningKey(string(data), password, cert)
			require.NoError(t, err)
			require.Equal(t, data, stored)
			require.True(t, pki.MatchesKey(restored, cert))
			if alg != "ed25519" {
				return
			}
			t.Run("OpenSSL", func(t *testing.T) {
				bin, err := exec.LookPath("openssl")
				if err != nil {
					t.Skip("OpenSSL not installed")
				}
				t.Setenv("WAYSPLICE_TEST_PASSPHRASE", password)
				cmd := exec.Command(bin, "pkey", "-passin", "env:WAYSPLICE_TEST_PASSPHRASE", "-pubout", "-outform", "DER")
				cmd.Stdin = bytes.NewReader(data)
				public, err := cmd.Output()
				require.NoError(t, err)
				want, err := x509.MarshalPKIXPublicKey(key.Public())
				require.NoError(t, err)
				require.Equal(t, want, public)

				plain, err := marshalSigningKey(key, "")
				require.NoError(t, err)
				cmd = exec.Command(bin, "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256", "-passout", "env:WAYSPLICE_TEST_PASSPHRASE")
				cmd.Stdin = bytes.NewReader(plain)
				sealed, err := cmd.Output()
				require.NoError(t, err)
				_, _, err = importSigningKey(string(sealed), password, cert)
				require.NoError(t, err)
			})
		})
	}
}

func TestChaosUnlockDuringWithdrawal(t *testing.T) {
	w := testWorkspace(t)
	w.call("POST", "issuers", authorityInput{ID: "root", Password: "root pass"}, 201)
	w.call("POST", "issuers", authorityInput{ID: "cluster", Parent: "root", Password: "cluster pass", Network: "lab", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}}, 201)
	w.call("POST", "members?cluster=cluster", memberInput{Name: "edge", Generate: true}, 200)
	dir := filepath.Dir(w.db.Path())
	require.NoError(t, w.Close())
	db, err := Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	w = workspaceTest{t, db, db.ManagementHandler(testToken, "")}
	m := w.view().Members[0]
	path := "members/" + m.Peer
	w.call("GET", path+"/bundle?cluster=cluster", nil, 200)
	retire := decision{target: target{Kind: "identity", ID: m.Peer}}
	preview := w.decision(retire, 200)
	require.Empty(t, preview.External)
	retire.Token = preview.Token
	require.JSONEq(t, `{"Issuer":"cluster"}`, string(w.call("POST", "decisions", retire, 423)))
	w.call("POST", "issuers/cluster/unlock", map[string]string{"Password": "wrong"}, 400)
	require.JSONEq(t, `{"Issuer":"cluster"}`, string(w.call("POST", path+"/grant?cluster=cluster", memberInput{}, 423)))
	w.call("POST", "issuers/cluster/unlock", map[string]string{"Password": "cluster pass"}, 204)

	before := w.call("GET", "issuers/cluster/list.crl", nil, 200)
	require.JSONEq(t, `{"Issuer":"root"}`, string(w.call("POST", "decisions", retire, 423)))
	require.Equal(t, before, w.call("GET", "issuers/cluster/list.crl", nil, 200))
	require.Empty(t, w.view().Pending)
	// Renew the grant while the first operator is unlocking the root.
	w.call("POST", path+"/grant?cluster=cluster", memberInput{}, 204)
	w.call("POST", "issuers/root/unlock", map[string]string{"Password": "root pass"}, 204)
	review := w.decision(retire, 409)
	require.NotEqual(t, retire.Token, review.Token)
	retire.Token = review.Token

	// Two tabs confirm the updated decision. Both must receive the same receipt.
	body, err := json.Marshal(retire)
	require.NoError(t, err)
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- panelRequest(w.api, "POST", "decisions", string(body)) }()
	}
	first, second := <-responses, <-responses
	require.Equal(t, http.StatusOK, first.Code)
	require.Equal(t, http.StatusOK, second.Code)
	require.JSONEq(t, first.Body.String(), second.Body.String())
	for _, id := range []string{"root", "cluster"} {
		crl, err := x509.ParseRevocationList(w.call("GET", "issuers/"+id+"/list.crl", nil, 200))
		require.NoError(t, err)
		require.Equal(t, "2", crl.Number.String())
	}
	require.True(t, w.view().Members[0].Identity.Archived)
}
