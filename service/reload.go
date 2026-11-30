package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/deploycfg"
	"gopkg.d7z.net/waysplice/service/localapi"
)

// The active configuration contains unique values.
func sameSet[T comparable](active, next []T) bool {
	if len(active) != len(next) {
		return false
	}
	if slices.Equal(active, next) {
		return true
	}
	remaining := make(map[T]struct{}, len(active))
	for _, v := range active {
		remaining[v] = struct{}{}
	}
	for _, v := range next {
		delete(remaining, v)
	}
	return len(remaining) == 0
}

func (c *config) restartFields(next *settings) []string {
	var fields []string
	changed := func(name string, diff bool) {
		if diff {
			fields = append(fields, name)
		}
	}
	changed("pki.service", c.PKI.Service != next.PKI.Service)
	changed("pki.renew", !slices.Equal(c.PKI.Renew, next.PKI.Renew))
	changed("pki.issuers_file", c.PKI.IssuersFile != next.PKI.IssuersFile || !reflect.DeepEqual(c.issuerRules, next.issuerRules))
	changed("management", c.host.SocketPath == "" && c.Management != next.Management)
	changed("pki.root_ca", c.PKI.RootCA != next.PKI.RootCA)
	changed("pki.cert", c.PKI.Cert != next.PKI.Cert)
	changed("pki.key", c.PKI.Key != next.PKI.Key)
	changed("pki.grant", c.PKI.Grant != next.PKI.Grant)
	changed("max_circuits", c.MaxCircuits != next.MaxCircuits)
	changed("circuits_per_neighbor", c.CircuitsPerNeighbor != next.CircuitsPerNeighbor)
	changed("relay", c.Relay != next.Relay)
	changed("anycast_ips", !slices.Equal(c.AnycastIPs, next.AnycastIPs))
	changed("broadcast", c.Broadcast != next.Broadcast)
	changed("multicast", c.Multicast.Enabled != next.Multicast.Enabled || !slices.Equal(c.Multicast.Groups, next.Multicast.Groups))
	changed("bytes_per_second", c.BytesPerSecond != next.BytesPerSecond)
	a, b := c.Transport, next.Transport
	changed("transport.listen", !a.Listen.equal(b.Listen))
	changed("transport.advertise", !a.Advertise.equal(&b.Advertise))
	changed("transport.hide_endpoints", a.HideEndpoints != b.HideEndpoints)
	changed("transport.socket_mark", a.SocketMark != b.SocketMark)
	changed("transport.alpn", a.ALPN != b.ALPN)
	changed("transport.curve_preferences", !slices.Equal(a.CurvePreferences, b.CurvePreferences))
	changed("interface.mode", c.Interface.Mode != next.Interface.Mode)
	changed("interface.name", c.Interface.Name != next.Interface.Name)
	changed("interface.mtu", c.Interface.MTU != next.Interface.MTU)
	changed("interface.route_table", c.Interface.RouteTable != next.Interface.RouteTable)
	changed("routes", !slices.Equal(c.Routes.Advertise, next.Routes.Advertise) || !sameSet(c.Routes.Accept, next.Routes.Accept))
	changed("forwards.mesh_to_host", !slices.Equal(c.Forwards.MeshToHost, next.Forwards.MeshToHost))
	changed("forwards.host_to_mesh", !slices.Equal(c.Forwards.HostToMesh, next.Forwards.HostToMesh))
	changed("probe.interval", c.Probe.Interval != next.Probe.Interval)
	changed("probe.failure_threshold", c.Probe.FailureThreshold != next.Probe.FailureThreshold)
	changed("dial_timeout", c.DialTimeout != next.DialTimeout)
	changed("revocation.mode", c.Revocation.Mode != next.Revocation.Mode)
	changed("revocation.cache_dir", c.Revocation.CacheDir != next.Revocation.CacheDir)
	changed("revocation.interval", c.Revocation.Interval != next.Revocation.Interval)
	return fields
}

// reload applies independent settings. The monitor owns
// the snapshots and serializes local changes with remote CRL installation.
func (c *config) reload(ctx context.Context, node *waysplice.Node, r *revocations) localapi.Report {
	var report localapi.Report
	record := func(name string, changed bool, err error) {
		switch {
		case err != nil:
			report.Failed = append(report.Failed, fmt.Sprintf("%s: %v", name, err))
		case changed:
			report.Applied = append(report.Applied, name)
		default:
			report.Unchanged = append(report.Unchanged, name)
		}
	}

	next, err := readSettings(c.path, c.host.StateDir)
	if err != nil {
		record("config", false, err)
	} else {
		if err := next.loadIssuerRules(); err != nil {
			record("pki.issuers_file", false, err)
		}
		report.Restart = c.restartFields(next)
		endpoints, parseErr := deploycfg.StaticEndpoints(next.StaticPeers, c.cluster)
		if parseErr != nil {
			record("static_peers", false, parseErr)
		} else if !sameSet(c.opts.Auth.TrustedEndpoints, endpoints) {
			report.Restart = append(report.Restart, "static_peers")
		}
		policy, err := next.PathPolicy.Parse()
		active := &c.opts.PathPolicy
		changed := err == nil && (active.Default != policy.Default || !maps.Equal(active.Peers, policy.Peers))
		if changed {
			err = node.ApplyPathPolicy(policy)
			if err == nil {
				*active = policy
			}
		}
		record("path_policy", changed, err)
		before := r.manual
		err = r.loadManual(next)
		record("revocation.manual", !maps.Equal(before.peers, r.manual.peers) || !maps.Equal(before.certificates, r.manual.certificates), err)
	}
	if r.publish() {
		record("revocation.policy", true, node.Revalidate(ctx))
	}

	set, _, err := loadCredentials(c.PKI)
	active := &c.opts.Auth.Certificates
	changed := err == nil && !sameCertificateChains(*active, set)
	if changed && (c.PKI.Service != "" || c.PKI.IssuersFile != "") && !slices.EqualFunc(active.Grant[1:], set.Grant[1:], bytes.Equal) {
		err = errors.New("restart to change the grant issuer chain and its CRL sources")
	} else if changed {
		err = node.ReloadCertificates(ctx, set)
		if err == nil {
			*active = set
		}
	}
	record("credentials", changed, err)

	return report
}
