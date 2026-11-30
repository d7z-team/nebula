package waysplice

import (
	"fmt"
	"net/netip"
	"slices"

	"gopkg.d7z.net/waysplice/pki"
)

// ImportedRoute selects an advertised downstream prefix. Via optionally pins
// outbound traffic to the gateway with this certified mesh primary address.
type ImportedRoute struct {
	Prefix netip.Prefix `json:"prefix"`
	Via    netip.Addr   `json:"via,omitzero"`
}

// MarshalYAML omits the optional gateway on automatically selected routes.
func (r ImportedRoute) MarshalYAML() (any, error) {
	fields := map[string]string{"prefix": r.Prefix.String()}
	if r.Via.IsValid() {
		fields["via"] = r.Via.String()
	}
	return fields, nil
}

// ImportedRoutes contains one host routing rule per destination prefix.
type ImportedRoutes []ImportedRoute

// Prefixes returns the destination networks to install on the host interface.
func (routes ImportedRoutes) Prefixes() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		prefixes = append(prefixes, r.Prefix)
	}
	return prefixes
}

func (s *topologyView) importRoute(dst netip.Addr) ImportedRoute {
	if !s.cluster.Contains(dst) && isTunnelUnicast(dst) {
		for _, r := range s.accept {
			if r.Prefix.Contains(dst) {
				return r
			}
		}
	}
	return ImportedRoute{}
}

// Route selects a mesh gateway for a downstream destination prefix.
type Route struct {
	Prefix netip.Prefix
	Via    PeerID
}

// RouteTable is an immutable host choice of gateways. Its zero value has no routes.
type RouteTable struct {
	cluster pki.Cluster
	routes  []Route
}

// NewRouteTable copies downstream routes and orders them by longest prefix.
func NewRouteTable(cluster pki.Cluster, routes []Route) (RouteTable, error) {
	routes = slices.Clone(routes)
	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		if r.Via == (PeerID{}) {
			return RouteTable{}, fmt.Errorf("missing gateway for %s", r.Prefix)
		}
		prefixes = append(prefixes, r.Prefix)
	}
	if err := validateDownstreamPrefixes(cluster, prefixes); err != nil {
		return RouteTable{}, err
	}
	slices.SortStableFunc(routes, func(a, b Route) int { return b.Prefix.Bits() - a.Prefix.Bits() })
	return RouteTable{cluster, routes}, nil
}

func validateDownstreamPrefixes(cluster pki.Cluster, prefixes []netip.Prefix) error {
	v4, v6 := cluster.MemberPrefixes()
	reserved := append(cluster.AnycastPools(), v4, v6)
	seen := make(map[netip.Prefix]bool, len(prefixes))
	for _, prefix := range prefixes {
		if !cluster.AllowsRoute(prefix) {
			return fmt.Errorf("invalid downstream prefix %s", prefix)
		}
		for _, p := range reserved {
			if p.Contains(prefix.Addr()) && p.Bits() <= prefix.Bits() {
				return fmt.Errorf("%s is reserved for mesh addresses", prefix)
			}
		}
		if seen[prefix] {
			return fmt.Errorf("duplicate route %s", prefix)
		}
		seen[prefix] = true
	}
	return nil
}

// InterfacePrefixes returns the member subnets, external VIP pools and
// downstream routes to install on a host interface at attachment time.
func (n *Node) InterfacePrefixes(routes RouteTable) []netip.Prefix {
	p := n.policy.Load()
	v4, v6 := p.cluster.MemberPrefixes()
	out := []netip.Prefix{v4, v6}
	for _, pool := range p.cluster.AnycastPools() {
		if !p.cluster.Subnet(pool.Addr()).IsValid() {
			out = append(out, pool)
		}
	}
	for _, r := range p.accept {
		out = append(out, r.Prefix)
	}
	for _, r := range routes.routes {
		if !slices.Contains(out, r.Prefix) {
			out = append(out, r.Prefix)
		}
	}
	return out
}

// Len returns the number of configured routes.
func (t RouteTable) Len() int { return len(t.routes) }

// Routes returns a copy of the routing entries.
func (t RouteTable) Routes() []Route { return slices.Clone(t.routes) }

// ResolveNextHop implements IPPortOptions.ResolveNextHop for downstream unicast.
func (t RouteTable) ResolveNextHop(ip netip.Addr, _ []byte) (PeerID, error) {
	if !t.cluster.Contains(ip) && isTunnelUnicast(ip) {
		for _, r := range t.routes {
			if r.Prefix.Contains(ip) {
				return r.Via, nil
			}
		}
	}
	return PeerID{}, ErrNextHopRequired
}
