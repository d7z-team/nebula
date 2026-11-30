package service

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type settings struct {
	deploycfg.File `yaml:",inline"`

	issuerRules map[string]deploycfg.IssuerRule
	path        string
	Transport   struct {
		Listen           *endpoints
		Advertise        endpoints
		HideEndpoints    bool   `yaml:"hide_endpoints"`
		SocketMark       uint32 `yaml:"socket_mark"`
		ALPN             string
		CurvePreferences []string `yaml:"curve_preferences"`
	}
	Probe struct {
		Interval         time.Duration
		FailureThreshold int `yaml:"failure_threshold"`
	}
	DialTimeout time.Duration `yaml:"dial_timeout"`
}

type config struct {
	logger *log.Logger
	*settings
	host     Options
	cluster  pki.Cluster
	opts     waysplice.Options
	bindings []deploycfg.Binding
}

func readChain(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertificatesPEM(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return certs, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	certs, err := readChain(path)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%s: expected one certificate", path)
	}
	return certs[0], nil
}

func sameCertificateChains(a, b waysplice.LocalCertificates) bool {
	return slices.EqualFunc(a.Node.Certificate, b.Node.Certificate, bytes.Equal) && slices.EqualFunc(a.Grant, b.Grant, bytes.Equal)
}

func loadCredentials(c deploycfg.PKI) (waysplice.LocalCertificates, []*x509.Certificate, error) {
	var set waysplice.LocalCertificates
	pair, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return set, nil, err
	}
	chain, err := readChain(c.Grant)
	if err != nil {
		return set, nil, err
	}
	if len(chain) < 2 {
		return set, nil, errors.New("grant requires a leaf and its cluster CA")
	}
	set.Node = pair
	for _, cert := range chain {
		set.Grant = append(set.Grant, cert.Raw)
	}
	return set, chain, nil
}

func (c *settings) resolve(path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(filepath.Dir(c.path), path)
}

func readYAML(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err = d.Decode(dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("%s: expected a single YAML document", path)
	}
	return nil
}

func (c *settings) loadIssuerRules() error {
	if c.PKI.IssuersFile == "" {
		return nil
	}
	return readYAML(c.resolve(c.PKI.IssuersFile), &c.issuerRules)
}

func readSettings(path, stateDir string) (*settings, error) {
	c := settings{path: path}
	if err := readYAML(path, &c); err != nil {
		return nil, err
	}
	pkiPath := func(path, name string) string {
		return c.resolve(cmp.Or(path, filepath.Join("pki", name)))
	}
	c.PKI.RootCA = pkiPath(c.PKI.RootCA, "root.pem")
	c.Revocation.CacheDir = c.resolve(cmp.Or(c.Revocation.CacheDir, filepath.Join(cmp.Or(stateDir, "state"), "crl")))
	c.PKI.Cert = pkiPath(c.PKI.Cert, "node.pem")
	c.PKI.Key = pkiPath(c.PKI.Key, "node.key")
	c.PKI.Grant = pkiPath(c.PKI.Grant, "grant.pem")

	slices.Sort(c.PKI.Renew)
	c.PKI.Renew = slices.Compact(c.PKI.Renew)
	c.Interface.Mode = cmp.Or(c.Interface.Mode, deploycfg.DefaultMode)
	c.Revocation.Mode = cmp.Or(c.Revocation.Mode, deploycfg.CRLRequired)
	c.Revocation.Interval = cmp.Or(c.Revocation.Interval, 5*time.Minute)
	return &c, nil
}

func loadConfig(path string, opts Options) (*config, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := readSettings(absolute, opts.StateDir)
	if err != nil {
		return nil, err
	}

	if err := file.loadIssuerRules(); err != nil {
		return nil, err
	}
	if err := pkihttp.ValidateServiceURL(file.PKI.Service); err != nil {
		return nil, fmt.Errorf("pki.service: %w", err)
	}
	c := &config{settings: file, host: opts, logger: log.New(cmp.Or(opts.Diagnostics, io.Discard), "", 0)}
	auth := &c.opts.Auth
	if auth.RootCA, err = readCertificate(c.PKI.RootCA); err != nil {
		return nil, err
	}
	set, chain, err := loadCredentials(c.PKI)
	if err != nil {
		return nil, err
	}
	id, err := pki.ReadIdentity(chain[0])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.PKI.Grant, err)
	}
	auth.ClusterCA = chain[len(chain)-1]
	if err := auth.ClusterCA.CheckSignatureFrom(auth.RootCA); err != nil {
		return nil, fmt.Errorf("cluster CA signature: %w", err)
	}
	auth.Certificates = set
	c.cluster, err = pki.ReadClusterCA(auth.ClusterCA)
	if err != nil {
		return nil, err
	}
	c.opts.MaxCircuits = cmp.Or(c.MaxCircuits, waysplice.DefaultMaxCircuits)
	c.opts.InboundCircuitLimits.Default = cmp.Or(c.CircuitsPerNeighbor, c.opts.MaxCircuits/2+c.opts.MaxCircuits%2)
	c.opts.Topology, err = c.Topology(id)
	if err != nil {
		return nil, err
	}
	if c.opts.PathPolicy, err = c.PathPolicy.Parse(); err != nil {
		return nil, fmt.Errorf("path_policy: %w", err)
	}
	if c.Interface.Mode == "tun" && runtime.GOOS != "linux" {
		return nil, errors.New("TUN requires Linux")
	}
	if err := c.prepareTransport(); err != nil {
		return nil, err
	}
	if c.bindings, err = c.Bindings(id); err != nil {
		return nil, err
	}
	return c, nil
}
