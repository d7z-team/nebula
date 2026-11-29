// Package deploycfg defines the deployment settings used by the signing workspace and the node service.
package deploycfg

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/nebulatun"
	"gopkg.d7z.net/nebula/pki"
)

// Renewal selects an independent signing service for each leaf.
type Renewal struct {
	Identity string `yaml:",omitempty"`
	Grant    string `yaml:",omitempty"`
}

// File contains the settings emitted by the signing workspace.
type File struct {
	Renewal    Renewal `yaml:",omitempty"`
	Deployment `yaml:",inline"`
	Revocation Revocation `yaml:",omitempty"`
}

type Revocation struct {
	DenyPeers        []nebula.PeerID `yaml:"deny_peers,omitempty"`
	DenyCertificates []string        `yaml:"deny_certificates,omitempty"`
	CacheDir         string          `yaml:"cache_dir,omitempty"`
	Interval         time.Duration   `yaml:",omitempty"`
	CRLs             []CRLSource     `yaml:",omitempty"`
}

// Deployment contains settings generated for a mesh member.
type Deployment struct {
	MaxCircuits         int          `yaml:"max_circuits,omitempty"`
	CircuitsPerNeighbor int          `yaml:"circuits_per_neighbor,omitempty"`
	BytesPerSecond      int          `yaml:"bytes_per_second,omitempty"`
	Management          bool         `yaml:"management,omitempty"`
	StaticPeers         []string     `yaml:"static_peers,omitempty"`
	Relay               bool         `yaml:"relay,omitempty"`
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
		Advertise []netip.Prefix        `yaml:",omitempty"`
		Accept    nebula.ImportedRoutes `yaml:",omitempty"`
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
	_, err = c.Bindings(id)
	return err
}

func (c Deployment) Topology(id pki.Identity) (nebula.Topology, error) {
	if c.MaxCircuits < 0 || c.CircuitsPerNeighbor < 0 {
		return nebula.Topology{}, errors.New("max_circuits and circuits_per_neighbor must be non-negative")
	}
	local := nebula.Member{
		ID: id.ID, IPv4: id.IPv4, IPv6: id.IPv6,
		Transit: c.Relay, BytesPerSecond: c.BytesPerSecond,
		RoutedPrefixes: c.Routes.Advertise, AnycastIPs: c.AnycastIPs, MulticastGroups: c.Multicast.Groups,
	}
	for _, prefix := range local.RoutedPrefixes {
		if !id.AllowsRoute(prefix) {
			return nebula.Topology{}, fmt.Errorf("routes.advertise: %s outside local grant", prefix)
		}
	}
	for _, vip := range local.AnycastIPs {
		if !slices.Contains(id.AnycastIPs, vip) {
			return nebula.Topology{}, fmt.Errorf("anycast_ips: %s outside local grant", vip)
		}
	}
	if !c.Multicast.Enabled && len(c.Multicast.Groups) > 0 {
		return nebula.Topology{}, errors.New("multicast.groups requires multicast.enabled")
	}
	topology := nebula.Topology{
		Automatic: true, Members: []nebula.Member{local},
		AcceptRoutes: c.Routes.Accept, EnableBroadcast: c.Broadcast, EnableMulticast: c.Multicast.Enabled,
	}
	switch c.Interface.Mode {
	case "tun":
		tun := nebulatun.Options{Name: c.Interface.Name, RouteTable: c.Interface.RouteTable}
		if err := tun.ValidateRoutes(c.Routes.Accept.Prefixes()); err != nil {
			return nebula.Topology{}, err
		}
	case DefaultMode, "none", "external":
		if c.Interface.Name != "" || c.Interface.RouteTable != 0 {
			return nebula.Topology{}, errors.New("interface.name and route_table require tun")
		}
	default:
		return nebula.Topology{}, fmt.Errorf("interface.mode: unknown mode %q", c.Interface.Mode)
	}
	if c.Interface.Mode == "none" && (len(c.Routes.Accept)+len(c.Routes.Advertise)+len(c.AnycastIPs) > 0 || c.Interface.MTU != 0) {
		return nebula.Topology{}, errors.New("routes and MTU require an IP interface")
	}
	if mtu := c.Interface.MTU; mtu != 0 && (mtu < nebula.MinMTU || mtu > nebula.MaxIPPacketSize) {
		return nebula.Topology{}, fmt.Errorf("interface.mtu must be between %d and %d", nebula.MinMTU, nebula.MaxIPPacketSize)
	}
	return topology, nil
}

// StaticEndpoints parses physical entry points in order, coalescing equal addresses.
// A populated cluster also excludes its reserved mesh addresses.
func StaticEndpoints(entries []string, cluster pki.Cluster) ([]nebula.Endpoint, error) {
	var peers []nebula.Endpoint
	seen := make(map[nebula.Endpoint]bool, len(entries))
	for i, raw := range entries {
		proto, address, _ := strings.Cut(raw, "://")
		ap, err := netip.ParseAddrPort(address)
		ep := nebula.Endpoint{Network: proto, Address: ap}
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

// CRLSource binds a distribution point to a locally trusted CA certificate.
type CRLSource struct {
	Issuer     string
	IssuerFile string `yaml:"issuer_file,omitempty"`
	URL        string
	Via        string `yaml:",omitempty"`
	MinNumber  string `yaml:"min_number,omitempty"`
}

// Validate checks the distribution URL against the deployment's network.
func (s CRLSource) Validate(cluster pki.Cluster, mode string) error {
	u, err := url.Parse(s.URL)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return errors.New("expected an HTTP(S) CRL URL")
	}
	switch s.Via {
	case "", "host":
	case "mesh":
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !cluster.ValidPrimary(ip) {
			return errors.New("mesh URL requires a member primary IP")
		}
		if mode == "none" {
			return errors.New("mesh CRL subscription requires an IP interface")
		}
	default:
		return fmt.Errorf("unknown via %q", s.Via)
	}
	return nil
}
