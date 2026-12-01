package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"
)

var errNoExtension = errors.New("issuer returned the current certificate; check the renewal approval and CA expiry")

var errRestoreCredentials = errors.New("could not restore active credentials after a failed file replacement")

type renewalJob struct {
	localapi.RenewalStatus
	base, path string
	domain     []byte
	leaf       *x509.Certificate
}

func (j *renewalJob) schedule(set waysplice.LocalCertificates) {
	raw := set.Node.Certificate[0]
	if j.Role == pkihttp.Grant {
		raw = set.Grant[0]
	}
	// Service startup and reload have already validated both leaves.
	j.leaf, _ = x509.ParseCertificate(raw)
	lifetime := j.leaf.NotAfter.Sub(j.leaf.NotBefore)
	j.NextAttempt = pkihttp.WindowStart(j.leaf).Add(lifetime / 32 / 256 * time.Duration(pkihttp.Digest(raw)[0]))
	j.LastError = ""
	j.State = "scheduled"
}

func (j *renewalJob) fetch(ctx context.Context, client *http.Client, set waysplice.LocalCertificates) ([]byte, error) {
	base := strings.TrimRight(j.base, "/")
	data, err := pkihttp.Post(ctx, client, base+"/v1/challenge", nil)
	if err != nil {
		return nil, err
	}
	var challenge string
	if err = json.Unmarshal(data, &challenge); err != nil || challenge == "" {
		return nil, errors.New("invalid issuer challenge")
	}
	node := set.Node.Certificate[0]
	target := node
	if j.Role == pkihttp.Grant {
		target = set.Grant[0]
	}
	b := pkihttp.Binding{Role: j.Role, Authority: pkihttp.Digest(j.domain), Node: pkihttp.Digest(node), Target: pkihttp.Digest(target), Challenge: challenge}
	csr, err := b.Sign(set.Node.PrivateKey.(crypto.Signer))
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(pkihttp.Request{Node: node, CSR: csr})
	if err != nil {
		return nil, err
	}
	return pkihttp.Post(ctx, client, base+"/v1/renew/"+j.Role, payload)
}

// install runs on the monitor along with manual reloads and revocation changes.
func (j *renewalJob) install(ctx context.Context, node *waysplice.Node, active *waysplice.LocalCertificates, data []byte) error {
	chain, err := pki.ParseCertificatesPEM(data)
	if err != nil {
		return err
	}
	leaf := chain[0]
	next := *active
	oldDER := active.Node.Certificate
	if j.Role == pkihttp.Grant {
		oldDER = active.Grant
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, j.leaf.RawSubjectPublicKeyInfo) || !reflect.DeepEqual(leaf.Subject.Names, j.leaf.Subject.Names) {
		return errors.New("renewal changed the key or subject")
	}
	equalDER := func(cert *x509.Certificate, der []byte) bool { return bytes.Equal(cert.Raw, der) }
	if !slices.EqualFunc(chain[1:], oldDER[1:], equalDER) {
		return errors.New("renewal changed the issuer chain")
	}
	if bytes.Equal(leaf.Raw, j.leaf.Raw) {
		return errNoExtension
	}
	if !leaf.NotAfter.After(j.leaf.NotAfter) {
		return errors.New("renewed certificate does not extend validity")
	}
	if j.Role == pkihttp.Grant {
		oldID, err := pki.ReadIdentity(j.leaf)
		if err != nil {
			return err
		}
		id, err := pki.ReadIdentity(leaf)
		if err != nil || !reflect.DeepEqual(oldID, id) {
			return errors.New("renewed grant changed membership or permissions")
		}
		next.Grant = slices.Clone(active.Grant)
		next.Grant[0] = leaf.Raw
	} else {
		next.Node.Certificate = slices.Clone(active.Node.Certificate)
		next.Node.Certificate[0] = leaf.Raw
		next.Node.Leaf = leaf
	}
	disk, err := readChain(j.path)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(disk, oldDER, equalDER) {
		return errors.New("credential file changed on disk")
	}
	if !node.ControlStatus().Ready {
		return errors.New("current local credentials are not authorized")
	}
	name, err := atomicfile.Stage(j.path, data)
	if err != nil {
		return err
	}
	if err = node.ReloadCertificates(ctx, next); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err = os.Rename(name, j.path); err != nil {
		_ = os.Remove(name)
		if rollback := node.ReloadCertificates(ctx, *active); rollback != nil {
			return errors.Join(errRestoreCredentials, err, rollback)
		}
		return err
	}
	*active = next
	return nil
}

func (j *renewalJob) finish(ctx context.Context, c *config, node *waysplice.Node, requested waysplice.LocalCertificates, data []byte, err error) error {
	active := &c.opts.Auth.Certificates
	if !sameCertificateChains(*active, requested) {
		j.schedule(*active)
		return nil
	}
	state := "retrying"
	if err == nil {
		err = j.install(ctx, node, active, data)
		state = "install_failed"
		if errors.Is(err, errNoExtension) {
			state = "needs_review"
		}
	} else {
		var response *pkihttp.ResponseError
		if !time.Now().Before(j.leaf.NotAfter) || errors.As(err, &response) && (response.Code == http.StatusForbidden || response.Code == http.StatusUnauthorized || response.Code == http.StatusNotFound) {
			state = "needs_review"
		}
	}
	j.schedule(*active)
	if err != nil {
		j.State = state
		delay := min(time.Hour, max(5*time.Second, time.Until(j.leaf.NotAfter)/8))
		if time.Now().After(j.leaf.NotAfter) {
			delay = time.Hour
		}
		if retry := time.Now().Add(delay); retry.After(j.NextAttempt) {
			j.NextAttempt = retry
		}
		j.LastError = err.Error()
		c.logger.Printf("%s renewal failed: %v", j.Role, err)
	} else {
		c.logger.Printf("renewed %s until %s", j.Role, j.leaf.NotAfter)
	}
	return err
}
