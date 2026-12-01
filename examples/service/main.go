// Command service starts a deployment in-process and reads its live status.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service"
)

func main() {
	path := flag.String("c", "", "deployment file (defaults to a temporary loopback node)")
	flag.Parse()
	if err := run(context.Background(), *path); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, path string) (result error) {
	if path == "" {
		dir, err := os.MkdirTemp("", "waysplice-service-*")
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, os.RemoveAll(dir)) }()
		options, err := demo.NodeOptions(demo.NewHost(1))
		if err != nil {
			return err
		}
		if err := demo.WriteCredentials(dir, options[0].Auth); err != nil {
			return err
		}
		path = filepath.Join(dir, "node.yml")
		const deployment = `revocation: {required: false}
max_circuits: 1024
circuits_per_neighbor: 256
transport:
  listen:
    udp:
      - 127.0.0.1:0
forwards:
  host_to_mesh:
    - protocol: tcp
      listen: 127.0.0.1:0
      target: 10.13.0.2:8080
`
		if err := os.WriteFile(path, []byte(deployment), 0o600); err != nil {
			return err
		}
	}
	svc, err := service.Start(ctx, path, service.Options{})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, svc.Close()) }()
	status, err := svc.Status(ctx, netip.Addr{})
	if err != nil {
		return err
	}
	fmt.Printf("peer=%s ipv4=%s ipv6=%s ready=%t\n", status.Node.Peer, status.Addresses.IPv4, status.Addresses.IPv6, status.Node.Ready)
	for _, f := range status.Forwards {
		fmt.Printf("%s %s %s -> %s\n", f.Direction, f.Protocol, f.Listen, f.Target)
	}
	return nil
}
