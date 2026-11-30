// Command relay carries an IP request and reply through a relay with unpublished endpoints.
package main

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	a, r, b := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	circuit := []waysplice.PeerID{a.ID, r.ID, b.ID}
	r.Restricted = true
	r.Transit = true
	a.Links = []waysplice.PeerID{circuit[1]}
	b.Links = []waysplice.PeerID{circuit[1]}
	r.Links = []waysplice.PeerID{circuit[0], circuit[2]}
	options, err := demo.NodeOptions(a, r, b)
	if err != nil {
		return err
	}
	options[1].Transport.HideEndpoints = true
	options[1].InboundCircuitLimits.Default = 8
	// The relay probes every five seconds and retries offline neighbors every two.
	options[1].Probe.Interval = 5 * time.Second
	options[0].PathPolicy = waysplice.PathPolicy{Peers: map[netip.Addr]waysplice.PathMode{b.IPv4: waysplice.RelayOnly}}
	options[2].PathPolicy = waysplice.PathPolicy{Peers: map[netip.Addr]waysplice.PathMode{a.IPv4: waysplice.RelayOnly}}
	nodes, err := demo.Listen(context.Background(), "udp", options)
	if err != nil {
		return err
	}
	for _, node := range nodes {
		defer node.Close()
	}
	for _, node := range nodes {
		if err := node.Start(); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// R opens both authorized adjacencies. Either side can then open a circuit stream.
	for _, neighbor := range []waysplice.PeerID{circuit[0], circuit[2]} {
		if err := nodes[1].ConnectPeerID(ctx, neighbor); err != nil {
			return err
		}
	}
	// The hidden relay has no dialable endpoint. Wait for its incoming
	// connections to be registered at both ends before opening the circuit.
	for _, edge := range []*waysplice.Node{nodes[0], nodes[2]} {
		for {
			if _, ok := edge.PreferredPath(r.ID); ok {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if err := nodes[0].ConnectPeer(ctx, b.IPv6); err != nil {
		return fmt.Errorf("connect A to B through R: %w", err)
	}
	path, ok := nodes[0].PreferredPath(nodes[2].ID())
	if !ok || !slices.Equal(path.Circuit, circuit) {
		return fmt.Errorf("unexpected path to B: %v", path)
	}
	next := path.Circuit[1]
	matches, err := nodes[0].ResolveIP(ctx, r.IPv4)
	if err != nil {
		return err
	}
	if len(matches) != 1 || matches[0].Peer != next || len(matches[0].Endpoints) != 0 {
		return fmt.Errorf("unexpected introduction for R: %v", matches)
	}
	fmt.Printf("active circuit: A -> R -> B, next hop %s advertises no endpoints\n", next)

	if err := nodes[1].SetTransitDraining(true); err != nil {
		return err
	}
	fmt.Printf("draining relay with %d transit circuit(s)\n", nodes[1].RelayStatus().TransitCircuits)
	if err := demo.ExchangeIPv6(ctx, nodes[0], nodes[2], circuit[2]); err != nil {
		return err
	}
	fmt.Println("IP request and reply delivered")
	return nil
}
