// Package deploycfg defines the deployment settings used by the signing workspace and the node service.
package deploycfg

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/waysplicetun"
)

// PKI selects the node credentials and optional online certificate service.
type PKI struct {
	RootCA      string   `yaml:"root_ca,omitempty"`
	Cert        string   `yaml:",omitempty"`
	Key         string   `yaml:",omitempty"`
	Grant       string   `yaml:",omitempty"`
	Service     string   `yaml:",omitempty"`
	Renew       []string `yaml:",omitempty"`
	IssuersFile string   `yaml:"issuers_file,omitempty"`
}

// IssuerRule is generated for a specific DER fingerprint in a deployment.
type IssuerRule struct {
	Service     *string `yaml:",omitempty"`
	Certificate string  `yaml:",omitempty"`
	MinNumber   string  `yaml:"min_number,omitempty"`
}

// File contains the settings emitted by the signing workspace.
type File struct {
	PKI        PKI `yaml:",omitempty"`
	Deployment `yaml:",inline"`
	Revocation Revocation `yaml:",omitempty"`
}

const (
	CRLRequired = "required"
	CRLOffline  = "offline"
)

type Revocation struct {
	Mode             string             `yaml:",omitempty"`
	DenyPeers        []waysplice.PeerID `yaml:"deny_peers,omitempty"`
	DenyCertificates []string           `yaml:"deny_certificates,omitempty"`
	CacheDir         string             `yaml:"cache_dir,omitempty"`
	Interval         time.Duration      `yaml:",omitempty"`
}

// Deployment contains settings generated for a mesh member.
type Deployment struct {
	MaxCircuits         int          `yaml:"max_circuits,omitempty"`
	CircuitsPerNeighbor int          `yaml:"circuits_per_neighbor,omitempty"`
	BytesPerSecond      int          `yaml:"bytes_per_second,omitempty"`
	Management          bool         `yaml:"management,omitempty"`
	StaticPeers         []string     `yaml:"static_peers,omitempty"`
	Relay               bool         `yaml:"relay,omitempty"`
	PathPolicy          PathPolicy   `yaml:"path_policy,omitempty"`
	AnycastIPs          []netip.Addr `yaml:"anycast_ips,omitempty"`
	Broadcast           bool         `yaml:"broadcast,omitempty"`
	Multicast           struct {
		Enabled bool         `yaml:",omitempty"`
		Groups  []netip.Addr `yaml:",omitempty"`
	} `yaml:",omitempty"`
	Interface struct {
		Mode       string `yaml:"mode,omitempty"`
		Name       string `yaml:"name,omitempty"`
		MTU        uint32 `yaml:"mtu,omitempty"`
		RouteTable uint32 `yaml:"route_table,omitempty"`
	} `yaml:",omitempty"`
	Forwards struct {
		MeshToHost []Forward `yaml:"mesh_to_host,omitempty"`
		HostToMesh []Forward `yaml:"host_to_mesh,omitempty"`
	} `yaml:"forwards,omitempty"`
	Routes struct {
		Advertise []netip.Prefix           `yaml:",omitempty"`
		Accept    waysplice.ImportedRoutes `yaml:",omitempty"`
	} `yaml:"routes,omitempty"`
}

const DefaultMode = "netstack"

// Validate checks the deployment against the member's grant and cluster before export.
func (c Deployment) Validate(cluster pki.Cluster, id pki.Identity) error {
	topology, err := c.Topology(id)
	if err != nil {
		return err
	}
	if err := topology.Validate(cluster, id.ID); err != nil {
		return err
	}
	policy, err := c.PathPolicy.Parse()
	if err != nil {
		return fmt.Errorf("path_policy: %w", err)
	}
	if err := policy.Validate(cluster, id.Addresses); err != nil {
		return fmt.Errorf("path_policy: %w", err)
	}
	_, err = c.Bindings(id)
	return err
}

// PathPolicy is the YAML and management representation of a node's path policy.
type PathPolicy struct {
	Default string            `yaml:",omitempty"`
	Peers   map[string]string `yaml:",omitempty"`
}

// Parse converts the configured modes and addresses to their canonical forms.
func (p PathPolicy) Parse() (waysplice.PathPolicy, error) {
	var policy waysplice.PathPolicy
	switch p.Default {
	case "", waysplice.Auto.String():
	case waysplice.DirectOnly.String():
		policy.Default = waysplice.DirectOnly
	default:
		return policy, errors.New("default must be auto or direct-only")
	}
	if len(p.Peers) == 0 {
		return policy, nil
	}
	policy.Peers = make(map[netip.Addr]waysplice.PathMode, len(p.Peers))
	for raw, value := range p.Peers {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return policy, fmt.Errorf("peers: invalid address %q", raw)
		}
		if _, exists := policy.Peers[ip]; exists {
			return policy, fmt.Errorf("peers: duplicate address %s", ip)
		}
		var mode waysplice.PathMode
		switch value {
		case waysplice.Auto.String():
			mode = waysplice.Auto
		case waysplice.DirectOnly.String():
			mode = waysplice.DirectOnly
		case waysplice.RelayOnly.String():
			mode = waysplice.RelayOnly
		default:
			return policy, fmt.Errorf("peers: %s must use auto, direct-only or relay-only", ip)
		}
		policy.Peers[ip] = mode
	}
	return policy, nil
}

func (c Deployment) Topology(id pki.Identity) (waysplice.Topology, error) {
	if c.MaxCircuits < 0 || c.CircuitsPerNeighbor < 0 {
		return waysplice.Topology{}, errors.New("max_circuits and circuits_per_neighbor must be non-negative")
	}
	local := waysplice.Member{
		ID: id.ID, IPv4: id.IPv4, IPv6: id.IPv6,
		Transit: c.Relay, BytesPerSecond: c.BytesPerSecond,
		RoutedPrefixes: c.Routes.Advertise, AnycastIPs: c.AnycastIPs, MulticastGroups: c.Multicast.Groups,
	}
	for _, prefix := range local.RoutedPrefixes {
		if !id.AllowsRoute(prefix) {
			return waysplice.Topology{}, fmt.Errorf("routes.advertise: %s outside local grant", prefix)
		}
	}
	for _, vip := range local.AnycastIPs {
		if !slices.Contains(id.AnycastIPs, vip) {
			return waysplice.Topology{}, fmt.Errorf("anycast_ips: %s outside local grant", vip)
		}
	}
	if !c.Multicast.Enabled && len(c.Multicast.Groups) > 0 {
		return waysplice.Topology{}, errors.New("multicast.groups requires multicast.enabled")
	}
	topology := waysplice.Topology{
		Automatic: true, Members: []waysplice.Member{local},
		AcceptRoutes: c.Routes.Accept, EnableBroadcast: c.Broadcast, EnableMulticast: c.Multicast.Enabled,
	}
	switch c.Interface.Mode {
	case "tun":
		tun := waysplicetun.Options{Name: c.Interface.Name, RouteTable: c.Interface.RouteTable}
		if err := tun.ValidateRoutes(c.Routes.Accept.Prefixes()); err != nil {
			return waysplice.Topology{}, err
		}
	case DefaultMode, "none", "external":
		if c.Interface.Name != "" || c.Interface.RouteTable != 0 {
			return waysplice.Topology{}, errors.New("interface.name and route_table require tun")
		}
	default:
		return waysplice.Topology{}, fmt.Errorf("interface.mode: unknown mode %q", c.Interface.Mode)
	}
	if c.Interface.Mode == "none" && (len(c.Routes.Accept)+len(c.Routes.Advertise)+len(c.AnycastIPs) > 0 || c.Interface.MTU != 0) {
		return waysplice.Topology{}, errors.New("routes and MTU require an IP interface")
	}
	if mtu := c.Interface.MTU; mtu != 0 && (mtu < waysplice.MinMTU || mtu > waysplice.MaxIPPacketSize) {
		return waysplice.Topology{}, fmt.Errorf("interface.mtu must be between %d and %d", waysplice.MinMTU, waysplice.MaxIPPacketSize)
	}
	return topology, nil
}

// StaticEndpoints parses physical entry points in order, coalescing equal addresses.
// A populated cluster also excludes its reserved mesh addresses.
func StaticEndpoints(entries []string, cluster pki.Cluster) ([]waysplice.Endpoint, error) {
	var peers []waysplice.Endpoint
	seen := make(map[waysplice.Endpoint]bool, len(entries))
	for i, raw := range entries {
		proto, address, _ := strings.Cut(raw, "://")
		ap, err := netip.ParseAddrPort(address)
		ep := waysplice.Endpoint{Network: proto, Address: ap}
		ip := ap.Addr().WithZone("")
		if err != nil || !ep.Valid() || cluster.Contains(ip) {
			return nil, fmt.Errorf("static_peers[%d]: expected physical tcp:// or udp:// endpoint", i)
		}
		if !seen[ep] {
			seen[ep] = true
			peers = append(peers, ep)
		}
	}
	return peers, nil
}

// Forward maps a TCP or UDP listener to a service on the other network.
type Forward struct{ Protocol, Listen, Target string }

type Binding struct {
	Mesh           bool
	Protocol       string
	Listen, Target netip.AddrPort
}

func (c Deployment) Bindings(id pki.Identity) ([]Binding, error) {
	var bindings []Binding
	for _, group := range []struct {
		mesh  bool
		rules []Forward
		name  string
	}{{true, c.Forwards.MeshToHost, "mesh_to_host"}, {false, c.Forwards.HostToMesh, "host_to_mesh"}} {
		for i, r := range group.rules {
			where := fmt.Sprintf("forwards.%s[%d]", group.name, i)
			if c.Interface.Mode != "netstack" {
				return nil, fmt.Errorf("%s requires netstack", where)
			}
			if r.Protocol != "udp" && r.Protocol != "tcp" {
				return nil, fmt.Errorf("%s.protocol: expected tcp or udp", where)
			}
			target, err := netip.ParseAddrPort(r.Target)
			if err != nil || target.Port() == 0 || target.Addr().IsUnspecified() || target.Addr().IsMulticast() || target.Addr().Is4In6() || !group.mesh && target.Addr().Zone() != "" {
				return nil, fmt.Errorf("%s.target: invalid service %q", where, r.Target)
			}
			var addrs []netip.AddrPort
			if group.mesh && strings.HasPrefix(r.Listen, ":") {
				p, err := strconv.ParseUint(r.Listen[1:], 10, 16)
				if err != nil || p == 0 {
					return nil, fmt.Errorf("%s.listen: expected a port in 1..65535", where)
				}
				for _, a := range []netip.Addr{id.IPv4, id.IPv6} {
					addrs = append(addrs, netip.AddrPortFrom(a, uint16(p)))
				}
			} else {
				ap, err := netip.ParseAddrPort(r.Listen)
				if err != nil || ap.Addr().Is4In6() || ap.Addr().IsMulticast() || group.mesh && ap.Addr() != id.IPv4 && ap.Addr() != id.IPv6 && !slices.Contains(c.AnycastIPs, ap.Addr()) {
					return nil, fmt.Errorf("%s.listen: invalid bind address %q", where, r.Listen)
				}
				addrs = append(addrs, ap)
			}
			for _, ap := range addrs {
				if ap.Port() != 0 && slices.ContainsFunc(bindings, func(b Binding) bool {
					return b.Mesh == group.mesh && b.Protocol == r.Protocol && b.Listen.Port() == ap.Port() && b.Listen.Addr().Is4() == ap.Addr().Is4() &&
						(b.Listen == ap || b.Listen.Addr().IsUnspecified() || ap.Addr().IsUnspecified())
				}) {
					return nil, fmt.Errorf("%s.listen: duplicate %s", where, ap)
				}
				bindings = append(bindings, Binding{group.mesh, r.Protocol, ap, target})
			}
		}
	}
	return bindings, nil
}
