package pki

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOfflinePKI(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PATH", "")
	command := func(args ...string) string {
		t.Helper()
		var b bytes.Buffer
		require.NoError(t, Run(args, nil, &b, &b), "%v", args)
		return b.String()
	}
	command("keygen", "-algorithm", "rsa", "-out", "ca.key")
	command("root", "-name", "Test CA", "-key", "ca.key", "-path-len", "2", "-signature-algorithm", "SHA384-RSAPSS", "-out", "ca.pem")
	require.Contains(t, command("inspect", "-in", "ca.pem"), "signature=SHA384-RSAPSS")
	err := Run([]string{"root", "-name", "Mismatched signer", "-key", "ca.key", "-signature-algorithm", "Ed25519"}, nil, io.Discard, io.Discard)
	require.Error(t, err)
	command("keygen", "-out", "issuer.key")
	command("request", "-key", "issuer.key", "-out", "issuer.csr")
	issuerHash := strings.TrimSpace(command("inspect", "-in", "issuer.csr", "-fingerprint"))
	err = Run([]string{"issue", "-role", "ca", "-cluster", "-name", "Lab CA", "-in", "issuer.csr", "-approved-key", issuerHash, "-ca", "ca.pem", "-ca-key", "ca.key"}, nil, io.Discard, io.Discard)
	require.ErrorContains(t, err, "-network")
	issuer := command("issue", "-role", "ca", "-signature-algorithm", "SHA256-RSAPSS", "-name", "Lab CA", "-in", "issuer.csr", "-approved-key", issuerHash,
		"-ca", "ca.pem", "-ca-key", "ca.key", "-network", "lab", "-path-len", "1", "-routes", "192.0.2.0/24", "-cluster", "-anycast-pools", "10.0.0.128/26", "-permit-ips", "10.0.0.0/24,fd42::/64")
	require.NoError(t, os.WriteFile("issuer.pem", []byte(issuer), 0o600))
	caDetails := command("inspect", "-in", "issuer.pem")
	require.Contains(t, caDetails, "publicKey=Ed25519 signature=SHA256-RSAPSS")
	require.Contains(t, caDetails, "memberIPv4=10.0.0.0/24 memberIPv6=fd42::/64")
	require.Contains(t, caDetails, "extendedKeyUsage=[codeSigning]")
	require.Contains(t, caDetails, "pathLen=1")
	command("keygen", "-out", "site.key")
	command("request", "-key", "site.key", "-out", "site.csr")
	siteHash := strings.TrimSpace(command("inspect", "-in", "site.csr", "-fingerprint"))
	command("issue", "-role", "ca", "-name", "Members only", "-in", "site.csr", "-approved-key", siteHash,
		"-ca", "issuer.pem", "-ca-key", "issuer.key", "-permit-ips", "10.0.0.0/25,fd42::/65", "-routes", "", "-out", "members.pem")
	require.Contains(t, command("inspect", "-in", "members.pem"), "routes=[]")
	site := command("issue", "-role", "ca", "-name", "Site", "-in", "site.csr", "-approved-key", siteHash,
		"-ca", "issuer.pem", "-ca-key", "issuer.key", "-permit-ips", "10.0.0.0/25,fd42::/65", "-routes", "192.0.2.0/25", "-anycast-pools", "10.0.0.128/26")
	require.NoError(t, os.WriteFile("site-chain.pem", []byte(site+issuer), 0o600))
	command("keygen", "-out", "node.key")
	command("request", "-key", "node.key", "-name", "client", "-out", "node.csr")
	hash := strings.TrimSpace(command("inspect", "-in", "node.csr", "-fingerprint"))
	for _, role := range []string{"grant", "ca"} {
		err := Run([]string{
			"issue", "-role", role, "-in", "node.csr", "-approved-key", issuerHash,
			"-name", "node", "-ca", "issuer.pem", "-ca-key", "issuer.key",
			"-ipv4", "10.0.0.1", "-ipv6", "fd42::1",
		}, nil, io.Discard, io.Discard)
		require.ErrorContains(t, err, "fingerprint")
	}
	command("keygen", "-out", "identity.key")
	command("request", "-key", "identity.key", "-out", "identity.csr")
	identityHash := strings.TrimSpace(command("inspect", "-in", "identity.csr", "-fingerprint"))
	intermediate := command("issue", "-role", "ca", "-name", "Identity CA", "-in", "identity.csr", "-approved-key", identityHash, "-ca", "ca.pem", "-ca-key", "ca.key", "-crl-url", "https://pki.example/root.crl")
	root, err := os.ReadFile("ca.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("identity-chain.pem", append([]byte(intermediate), root...), 0o600))
	identityDetails := command("inspect", "-in", "identity-chain.pem")
	require.Contains(t, identityDetails, "extendedKeyUsage=[clientAuth serverAuth]")
	require.Contains(t, identityDetails, "pathLen=0")
	node := command("issue", "-role", "node", "-in", "node.csr", "-approved-key", hash, "-ca", "identity-chain.pem", "-ca-key", "identity.key", "-crl-url", "http://10.13.0.10:8080/identity.crl", "-crl-url", "https://pki.example/identity.crl")
	require.NoError(t, os.WriteFile("node.pem", []byte(node+intermediate), 0o600))
	require.Contains(t, command("inspect", "-in", "node.pem"), "crlDistributionPoints=[http://10.13.0.10:8080/identity.crl https://pki.example/identity.crl]")
	command("verify", "-peer", hash, "-root", "ca.pem", "-in", "node.pem")
	leaf := command("issue", "-role", "grant", "-in", "node.csr", "-name", "node", "-approved-key", hash, "-ca", "site-chain.pem", "-ca-key", "site.key",
		"-anycast-ips", "10.0.0.130,10.0.0.131", "-routes", "192.0.2.0/25", "-ipv4", "10.0.0.1", "-ipv6", "fd42::1")
	require.NoError(t, os.WriteFile("chain.pem", []byte(leaf+site+issuer), 0o600))
	details := command("inspect", "-in", "chain.pem")
	require.Contains(t, details, "routes=[192.0.2.0/25]")
	require.Contains(t, details, "anycastIPs=[10.0.0.130 10.0.0.131]")
	require.Contains(t, command("verify", "-role", "grant", "-peer", hash, "-root", "ca.pem", "-cluster-ca", "issuer.pem", "-in", "chain.pem"), "node")
}

func TestHelp(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-h"}, "keygen|root|request|issue|inspect|verify"},
		{[]string{"issue", "-h"}, "-approved-key"},
		{[]string{"verify", "-h"}, "node or grant"},
	} {
		var b bytes.Buffer
		require.NoError(t, Run(tc.args, nil, &b, &b))
		require.Contains(t, b.String(), tc.want)
	}
}
