package service

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func TestPathPolicyReload(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	ip := netip.MustParseAddr("fd13::2")
	const first = "path_policy:\n  default: direct-only\n  peers:\n    fd13::2: relay-only\n"
	write := func(policy string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte("revocation: {mode: offline}\ninterface:\n  mode: none\ntransport:\n  listen: {}\n"+policy), 0o600))
	}
	write(first)
	svc, err := Start(t.Context(), path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	pathPolicy := func() *localapi.PathPolicy {
		t.Helper()
		view, err := svc.Status(t.Context(), ip)
		require.NoError(t, err)
		require.NotNil(t, view.Destination)
		return view.Destination.PathPolicy
	}
	require.Equal(t, &localapi.PathPolicy{Configured: "relay-only"}, pathPolicy())
	write(first + "    fd13:0::2: auto\n")
	report, err := svc.Reload(t.Context())
	require.NoError(t, err)
	require.Contains(t, strings.Join(report.Failed, " "), "path_policy: peers: duplicate address fd13::2")
	require.Equal(t, &localapi.PathPolicy{Configured: "relay-only"}, pathPolicy())
	write("path_policy:\n  default: direct-only\n")
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Contains(t, report.Applied, "path_policy")
	require.Equal(t, &localapi.PathPolicy{Configured: "direct-only"}, pathPolicy())

	write("path_policy:\n  peers:\n    fd13::1: relay-only\n")
	require.ErrorContains(t, Check(t.Context(), path, Options{}), "must be another member's cluster primary address")
}

func TestReloadAppliesRevocationWhileCredentialsIncomplete(t *testing.T) {
	self := demo.NewHost(1)
	opts, err := demo.NodeOptions(self)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	const original = "revocation: {mode: offline}\nroutes: {accept: [{prefix: 192.0.2.0/24, via: fd13::2}, {prefix: 2001:db8::/48}]}\nstatic_peers: ['tcp://[::1]:4242','udp://127.0.0.1:4242']\n"
	write := func(file, content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600))
	}
	write("node.yml", original)
	t.Chdir(dir)
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	c, err := loadConfig("node.yml", Options{})
	t.Chdir(t.TempDir())
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "state", "crl"), c.Revocation.CacheDir)
	node, r, err := c.prepare(t.Context(), true)
	require.NoError(t, err)
	defer node.Close()

	write("node.yml", "revocation: {mode: offline}\nroutes: {accept: [{prefix: 2001:db8::/48}, {prefix: 192.0.2.0/24, via: fd13::2}]}\nstatic_peers: ['udp://127.0.0.1:4242','tcp://[0:0:0:0:0:0:0:1]:4242','udp://127.0.0.1:4242']\n")
	same := c.reload(t.Context(), node, r)
	require.Empty(t, same.Restart)
	require.Empty(t, same.Failed)
	write("node.yml", strings.Replace(original, "fd13::2", "fd13::3", 1))
	require.Equal(t, []string{"routes"}, c.reload(t.Context(), node, r).Restart)
	write("node.yml", original+"max_circuits: 1024\ncircuits_per_neighbor: 256\n")
	resized, err := loadConfig(c.path, Options{})
	require.NoError(t, err)
	require.Equal(t, 1024, resized.opts.MaxCircuits)
	require.Equal(t, 256, resized.opts.InboundCircuitLimits.Default)
	require.Equal(t, 256, c.opts.InboundCircuitLimits.Default)
	require.ElementsMatch(t, []string{"max_circuits", "circuits_per_neighbor"}, c.reload(t.Context(), node, r).Restart)
	write("pki/grant.pem", "incomplete")
	write("node.yml", fmt.Sprintf("pki: {service: http://issuer.invalid}\ntransport: {listen: {tcp: []}}\nstatic_peers: ['tcp://127.0.0.1:4000']\nrevocation:\n  deny_peers: ['%s']\n", self.ID))
	require.ErrorContains(t, Check(t.Context(), c.path, Options{}), "pki.service")
	report := c.reload(t.Context(), node, r)
	require.ElementsMatch(t, []string{"pki.service", "transport.listen", "routes", "static_peers", "revocation.mode"}, report.Restart)
	require.Contains(t, report.Applied, "revocation.policy")
	require.Len(t, report.Failed, 1)
	require.Contains(t, report.Failed[0], "credentials")
	require.False(t, node.ControlStatus().Ready)

	write("node.yml", original+"pki: {issuers_file: missing.yml}\n")
	report = c.reload(t.Context(), node, r)
	require.Contains(t, report.Applied, "revocation.manual")
	require.Contains(t, report.Restart, "pki.issuers_file")
	require.Contains(t, strings.Join(report.Failed, " "), "missing.yml")
	require.ErrorContains(t, Check(t.Context(), c.path, Options{}), "missing.yml")
}
