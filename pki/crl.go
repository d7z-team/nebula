package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// ParseFullCRL verifies a direct, unpartitioned X.509 CRL in PEM or DER.
// The caller enforces freshness and monotonic updates against its accepted list.
func ParseFullCRL(data []byte, issuer *x509.Certificate) (*x509.RevocationList, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("expected one PEM CRL")
		}
		data = block.Bytes
	}
	list, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, err
	}
	if issuer == nil || !bytes.Equal(data, list.Raw) || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || len(list.AuthorityKeyId) > 0 && !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil, errors.New("unexpected CRL issuer or trailing data")
	}
	if err := list.CheckSignatureFrom(issuer); err != nil {
		return nil, err
	}
	if list.Number == nil || list.Number.Sign() < 0 || !list.NextUpdate.After(list.ThisUpdate) {
		return nil, errors.New("invalid CRL number or update window")
	}
	for _, ext := range list.Extensions {
		if ext.Critical || ext.Id.Equal([]int{2, 5, 29, 27}) || ext.Id.Equal([]int{2, 5, 29, 28}) {
			return nil, fmt.Errorf("unsupported CRL extension %s", ext.Id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical || ext.Id.Equal([]int{2, 5, 29, 29}) {
				return nil, fmt.Errorf("unsupported CRL entry extension %s", ext.Id)
			}
		}
		if entry.ReasonCode == 8 {
			return nil, errors.New("removeFromCRL requires a delta CRL")
		}
	}
	return list, nil
}

// RevocationIndex matches serial numbers within their signing authority.
// Build an index from verified lists before sharing it with readers.
type RevocationIndex map[issuedSerial]bool

type issuedSerial struct{ subject, key, serial string }

// Add includes entries from a full list verified for issuer.
func (idx RevocationIndex) Add(issuer *x509.Certificate, list *x509.RevocationList) {
	subject, key := string(issuer.RawSubject), string(issuer.RawSubjectPublicKeyInfo)
	for _, entry := range list.RevokedCertificateEntries {
		idx[issuedSerial{subject, key, entry.SerialNumber.String()}] = true
	}
}

// Revoked reports whether issuer revoked this certificate's serial number.
func (idx RevocationIndex) Revoked(cert, issuer *x509.Certificate) bool {
	return idx[issuedSerial{string(issuer.RawSubject), string(issuer.RawSubjectPublicKeyInfo), cert.SerialNumber.String()}]
}
