// Command pki issues and verifies a node identity and a dual-stack cluster grant in memory.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/pki"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	authority, issuer, err := demo.NewIssuers()
	if err != nil {
		return fmt.Errorf("create CA: %w", err)
	}
	clusterCA := issuer.Chain[0]
	siteKey, err := pki.GenerateKey("ml-dsa-44")
	if err != nil {
		return err
	}
	siteCSR, err := pki.CreateCSR(siteKey, pkix.Name{CommonName: "Demo site"})
	if err != nil {
		return err
	}
	siteID, err := pki.NewPeerID(siteKey.Public())
	if err != nil {
		return err
	}
	site, err := issuer.IssueCA(siteCSR, pki.CAProfile{
		Subject: siteCSR.Subject, NotBefore: clusterCA.NotBefore, NotAfter: clusterCA.NotAfter,
		PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/27"), netip.MustParsePrefix("fd13::/120")},
		Scope:        &pki.Scope{Network: "demo"},
	}, siteID)
	if err != nil {
		return err
	}
	siteIssuer := pki.Issuer{Chain: []*x509.Certificate{site, clusterCA, authority.Chain[0]}, Signer: siteKey}
	// A workstation with only the pinned public root can verify this delegation.
	if err := pki.ValidateIssuerChain(siteIssuer.Chain, time.Now()); err != nil {
		return err
	}
	key, err := pki.GenerateKey("ed25519")
	if err != nil {
		return err
	}
	// The issuer approves the known public key independently of the submitted CSR.
	enrollment, err := demo.Enrollment(key.Public(), netip.MustParseAddr("10.13.0.1"), netip.MustParseAddr("fd13::1"), nil)
	if err != nil {
		return err
	}
	csr, err := pki.CreateCSR(key, pkix.Name{CommonName: "alice"})
	if err != nil {
		return err
	}
	identityKey, err := pki.GenerateKey("ed25519")
	if err != nil {
		return err
	}
	identityCSR, err := pki.CreateCSR(identityKey, pkix.Name{CommonName: "Demo identity CA"})
	if err != nil {
		return err
	}
	root := authority.Chain[0]
	authority.CRLURLs = []string{"http://10.13.0.10:8080/root.crl", "https://pki.example/root.crl"}
	intermediate, err := authority.IssueCA(identityCSR, pki.CAProfile{Subject: identityCSR.Subject, NotBefore: root.NotBefore, NotAfter: root.NotAfter}, sha256.Sum256(identityCSR.RawSubjectPublicKeyInfo))
	if err != nil {
		return err
	}
	identityCA := pki.Issuer{Chain: []*x509.Certificate{intermediate, root}, Signer: identityKey, CRLURLs: []string{"http://10.13.0.10:8080/identity.crl", "https://pki.example/identity.crl"}}
	fmt.Printf("Identity CA EKU=%v, pathLen=%d\n", intermediate.ExtKeyUsage, intermediate.MaxPathLen)
	node, err := identityCA.IssueNode(csr, enrollment.PublicKeyHash, enrollment.NotBefore, enrollment.NotAfter)
	if err != nil {
		return err
	}
	id, _, err := pki.VerifyNode([]*x509.Certificate{node, intermediate}, root, x509.ExtKeyUsageServerAuth, time.Now())
	if err != nil {
		return err
	}
	enrollment.Name = "alice"
	leaf, err := siteIssuer.IssueGrant(csr, enrollment)
	if err != nil {
		return fmt.Errorf("issue leaf: %w", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(authority.Chain[0])
	cluster, err := pki.ReadClusterCA(clusterCA)
	if err != nil {
		return err
	}
	_, err = pki.VerifyGrant([]*x509.Certificate{leaf, site, clusterCA}, roots, cluster, id, time.Now())
	if err != nil {
		return fmt.Errorf("verify cluster grant: %w", err)
	}
	fmt.Printf("site CA public key: %s, signed by cluster with %s\n", site.PublicKeyAlgorithm, site.SignatureAlgorithm)
	fmt.Printf("verified %s on demo with a %s cluster grant\n", id, leaf.SignatureAlgorithm)
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now}},
	}, site, siteKey)
	if err != nil {
		return err
	}
	// On subsequent downloads, pass the last accepted list to preserve withdrawals.
	list, err := pki.ParseCRLUpdate(der, site, nil)
	if err != nil {
		return err
	}
	index := make(pki.RevocationIndex)
	index.Add(site, list)
	fmt.Printf("site CRL %s revokes this grant: %t\n", list.Number, index.Revoked(leaf, site))
	return nil
}
