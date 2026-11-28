// Command discovery finds a member through one physical neighbor and exchanges IP packets.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/examples/demo"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	neighbor, client, gateway := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	gateway.RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("172.30.0.0/24")}
	gateway.CertificateRoutes = gateway.RoutedPrefixes
	options, err := demo.NodeOptions(neighbor, client, gateway)
	if err != nil {
		return err
	}
	for i := range options {
		options[i].Topology.Automatic = true
		options[i].Topology.Members = []nebula.Member{options[i].Topology.Members[i]}
		// Publish the configured topology endpoint and accept NAT reports from our neighbor.
		options[i].Transport.AllowAdvertiseEndpoint = func(c nebula.EndpointCandidate) bool {
			return c.Source == nebula.EndpointFromTopology ||
				c.Source == nebula.EndpointFromObservation && c.Observer == neighbor.ID
		}
		// All three demo nodes use loopback for physical connections.
		options[i].Transport.AllowOutboundEndpoint = func(ep nebula.Endpoint) bool {
			return ep.Address.Addr().IsLoopback()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	entrance, err := demo.Listen(ctx, "udp", options[:1])
	if err != nil {
		return err
	}
	defer entrance[0].Close()
	ep := options[0].Topology.Members[0].Endpoints[0]
	for i := 1; i < len(options); i++ {
		options[i].Auth.TrustedEndpoints = []nebula.Endpoint{ep}
	}
	joining, err := demo.Listen(ctx, "udp", options[1:])
	if err != nil {
		return err
	}
	nodes := slices.Concat(entrance, joining)
	for _, n := range joining {
		defer n.Close()
	}
	for _, n := range nodes {
		if err := n.Start(); err != nil {
			return err
		}
	}
	for _, node := range joining {
		id, err := node.ConnectEndpoint(ctx, ep)
		if err != nil {
			return err
		}
		neighbors, direct, relayed := node.PathCounts()
		fmt.Printf("%s connected to %s (%d neighbors, %d direct paths, %d relayed paths)\n", node.ID(), id, neighbors, direct, relayed)
	}
	dst := netip.MustParseAddr("172.30.0.42")
	var matches []nebula.IPMatch
	for {
		matches, err = nodes[1].ResolveIP(ctx, dst)
		if err == nil {
			break
		}
		if !errors.Is(err, nebula.ErrPeerUnavailable) {
			return err
		}
		// A newly connected member may still be registering at the neighbor.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	target := matches[0]
	fmt.Printf("%s via %s (%s)\n", dst, target.Peer, target.Prefix)
	if err := nodes[1].ConnectPeerID(ctx, target.Peer); err != nil {
		return err
	}
	if err := demo.ExchangeIPv6(ctx, nodes[1], nodes[2], target.Peer); err != nil {
		return err
	}
	fmt.Printf("IPv6 reply from %s\n", target.Peer)
	for _, row := range nodes[1].InspectIP(target.Addresses.IPv4) {
		fmt.Printf("%s %s: peer=%s instance=%s node-sha256=%s grant-sha256=%s\n",
			row.Source, row.Decision, row.Peer, row.Instance, row.NodeSHA256, row.GrantSHA256)
	}
	return nil
}
