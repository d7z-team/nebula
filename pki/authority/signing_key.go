package authority

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/youmark/pkcs8"
)

const encryptedKeyLabel = "ENCRYPTED PRIVATE KEY"

var (
	signingKDF = pkcs8.PBKDF2Opts{SaltSize: 16, IterationCount: 600_000, HMACHash: crypto.SHA256}
	oidPBES2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
)

// Only the PBES2 / PBKDF2 / AES-CBC profile used by the signing workspace is accepted.
type encryptedPrivateKey struct {
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params struct {
			KDF struct {
				OID    asn1.ObjectIdentifier
				Params struct {
					Salt       []byte
					Iterations int
				}
			}
			Cipher struct {
				OID asn1.ObjectIdentifier
				IV  []byte
			}
		}
	}
	Data []byte
}

func marshalSigningKey(key crypto.Signer, password string) ([]byte, error) {
	der, err := pkcs8.MarshalPrivateKey(key, []byte(password), &pkcs8.Opts{Cipher: pkcs8.AES256CBC, KDFOpts: signingKDF})
	if err != nil {
		return nil, err
	}
	label := "PRIVATE KEY"
	if password != "" {
		label = encryptedKeyLabel
	}
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}), nil
}

// importSigningKey keeps the original encrypted DER. A clear key is encoded using the chosen password.
func importSigningKey(encoded, password string, cert *x509.Certificate) (crypto.Signer, []byte, error) {
	block, rest := pem.Decode([]byte(encoded))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("expected one PKCS#8 CA private key")
	}
	if block.Type == encryptedKeyLabel {
		if password == "" {
			return nil, nil, errors.New("password required for encrypted CA key")
		}
		signer, err := decryptSigningKey(block.Bytes, password, cert)
		if err != nil {
			return nil, nil, err
		}
		return signer, pem.EncodeToMemory(&pem.Block{Type: encryptedKeyLabel, Bytes: block.Bytes}), nil
	}
	signer, err := pki.ParseKeyPEM([]byte(encoded))
	if err != nil {
		return nil, nil, err
	}
	if !pki.MatchesKey(signer, cert) {
		return nil, nil, errors.New("issuer key mismatch")
	}
	key, err := marshalSigningKey(signer, password)
	return signer, key, err
}

// decryptSigningKey accepts the PBES2 profile used for local CA keys and OpenSSL exports.
func decryptSigningKey(der []byte, password string, cert *x509.Certificate) (crypto.Signer, error) {
	var envelope encryptedPrivateKey
	if rest, err := asn1.Unmarshal(der, &envelope); err != nil || len(rest) != 0 || !envelope.Algorithm.OID.Equal(oidPBES2) {
		return nil, errors.New("expected a PBES2 encrypted private key")
	}
	params := &envelope.Algorithm.Params
	if !params.KDF.OID.Equal(signingKDF.OID()) || !params.Cipher.OID.Equal(pkcs8.AES256CBC.OID()) {
		return nil, errors.New("expected PBKDF2 and AES-256-CBC for the CA key")
	}
	kdf := &params.KDF.Params
	if kdf.Iterations < 1 || kdf.Iterations > 10_000_000 {
		return nil, errors.New("invalid CA key derivation parameters")
	}
	if len(params.Cipher.IV) != aes.BlockSize || len(envelope.Data) == 0 || len(envelope.Data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-CBC parameters for the CA key")
	}
	key, err := pkcs8.ParsePKCS8PrivateKey(der, []byte(password))
	if err != nil {
		return nil, fmt.Errorf("unlock CA key: %w", err)
	}
	if !pki.MatchesKey(key, cert) {
		return nil, errors.New("issuer key mismatch")
	}
	return key.(crypto.Signer), nil
}

type lockedIssuer string

func (id lockedIssuer) Error() string { return fmt.Sprintf("unlock CA %s to sign", string(id)) }

func isEncryptedKey(key []byte) bool {
	return bytes.HasPrefix(key, []byte("-----BEGIN "+encryptedKeyLabel+"-----"))
}

func (s *issuerStore) signer(id string) (crypto.Signer, error) {
	key := s.tx.Bucket([]byte(signers)).Get([]byte(id))
	if len(key) == 0 {
		return nil, fmt.Errorf("issuer %s requires external signing", id)
	}
	if isEncryptedKey(key) {
		if signer, ok := s.unlocked.Load(id); ok {
			return signer.(crypto.Signer), nil
		}
		return nil, lockedIssuer(id)
	}
	return pki.ParseKeyPEM(key)
}

func (s *issuerStore) unlock(id, password string) error {
	block, _ := pem.Decode(s.tx.Bucket([]byte(signers)).Get([]byte(id)))
	if block == nil || block.Type != encryptedKeyLabel || password == "" {
		return errors.New("an encrypted CA key and its password are required")
	}
	a, err := s.get(id)
	if err != nil {
		return err
	}
	key, err := decryptSigningKey(block.Bytes, password, a.cert)
	if err == nil {
		s.unlocked.Store(id, key)
	}
	return err
}
