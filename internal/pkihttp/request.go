// Package pkihttp implements the node-facing renewal and CRL transport.
package pkihttp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

const (
	Identity   = "identity"
	Grant      = "grant"
	MaxMessage = 128 << 10
)

// Binding is encoded inside the signed CSR; Target is the leaf being renewed.
type Binding struct {
	Role                    string
	Challenge               string
	Authority, Node, Target []byte
}

var bindingOID = asn1.ObjectIdentifier{1, 2, 840, 113556, 1, 8000, 2554, 0x6823, 0xcd53, 0xe1ed, 0x409b, 0x96d5, 0x90ce56, 0xaa0c3b, 2}

func Digest(der []byte) []byte {
	h := sha256.Sum256(der)
	return h[:]
}

func Fingerprint(der []byte) string { return hex.EncodeToString(Digest(der)) }

func CRLURL(service, fingerprint string) string {
	return strings.TrimRight(service, "/") + "/v1/crls/" + fingerprint
}

type Request struct {
	Node []byte `json:"node"`
	CSR  []byte `json:"csr"`
}

func (b Binding) Sign(key crypto.Signer) ([]byte, error) {
	value, err := asn1.Marshal(b)
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{ExtraExtensions: []pkix.Extension{{Id: bindingOID, Value: value}}}, key)
}

func (r Request) Verify(role string) (*x509.CertificateRequest, Binding, error) {
	var b Binding
	csr, err := x509.ParseCertificateRequest(r.CSR)
	if err != nil {
		return nil, b, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, b, err
	}
	if len(csr.Extensions) != 1 || !csr.Extensions[0].Id.Equal(bindingOID) {
		return nil, b, errors.New("missing renewal binding")
	}
	rest, err := asn1.Unmarshal(csr.Extensions[0].Value, &b)
	if err != nil || len(rest) != 0 || b.Role != role || len(b.Authority) != sha256.Size || len(b.Target) != sha256.Size || !bytes.Equal(b.Node, Digest(r.Node)) || (role == Identity && !bytes.Equal(b.Target, b.Node)) {
		return nil, b, errors.New("invalid renewal binding")
	}
	return csr, b, nil
}

// NormalizeServiceURLs normalizes ordered bases, including a reverse proxy's external prefix.
func NormalizeServiceURLs(urls []string) ([]string, error) {
	var normalized []string
	for _, raw := range urls {
		base := strings.TrimRight(strings.TrimSpace(raw), "/")
		if !pki.ValidCRLURL(base) || strings.ContainsAny(base, "?#") {
			return nil, errors.New("expected HTTPS or numeric mesh HTTP service URLs without credentials, query or fragment")
		}
		if !slices.Contains(normalized, base) {
			normalized = append(normalized, base)
		}
	}
	return normalized, nil
}

func WindowStart(c *x509.Certificate) time.Time {
	return c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 3 * 2)
}
