# Waysplice

Waysplice is a Go library for connecting applications over a private IPv4/IPv6 network. Each node runs inside your process and has one certified address in each family. Peers communicate over QUIC or TLS 1.3 over TCP. They can use UDP hole punching to connect directly across NATs or reach each other through authorized relays.

Handle IP packets in Go, open TCP and UDP sockets with the user-space stack, or attach a Linux host through a TUN device. The standalone `waysplice serve` command runs the same library from a YAML deployment. Use `waysplice admin` on a signing workstation to issue credentials and export that deployment.

## Installation

Requires Go 1.27.3 or later.

```sh
go get gopkg.d7z.net/waysplice
```

Try two nodes on loopback with the self-contained Go example:

```sh
go run gopkg.d7z.net/waysplice/examples/quickstart@latest
```

To run a standalone node, build the command from the repository root and point it at your deployment. The walkthrough shows how to issue credentials and connect two nodes. [Two-process walkthrough](docs/quickstart.md) · [Deployment guide](docs/serve.md)

```sh
go build -o waysplice ./cmd/waysplice
./waysplice serve -c path/to/node.yml
```

Linux builds also provide Alpine, Debian, RPM, and Arch Linux packages for amd64 and arm64. Each package includes the default node configuration and the distribution's service file. [Linux installation](docs/serve.md#安装-linux-服务)

To issue certificates and prepare deployments in the browser, build the panel with Node.js 22.22+ (22.x) or 24.11+ and npm. The command prints a loopback URL and a token file path. Open the URL on your signing workstation and enter the token from that file. [Administration guide](docs/admin.md)

```sh
make build
./build/waysplice admin
```

## Usage

The receiver below connects to a member by its mesh IP and logs incoming packets. For this example, supply local credentials and transport, and include the remote member's physical endpoint in the topology. A UDP socket enables QUIC. To discover the member through an entry peer instead, connect to that peer before calling `ConnectPeer`. [Loading credentials and configuring a node](docs/integration.md)

```go
package meshapp

import (
	"context"
	"log"
	"net/netip"

	"gopkg.d7z.net/waysplice"
)

func Receive(ctx context.Context, opts waysplice.Options, peer netip.Addr) error {
	node, err := waysplice.New(ctx, opts)
	if err != nil {
		return err
	}
	defer node.Close()

	_, err = node.OpenIPPort(waysplice.IPPortOptions{
		Deliver: func(from waysplice.PeerID, packet []byte) {
			log.Printf("received %d bytes from %s", len(packet), from)
		},
	})
	if err != nil {
		return err
	}
	if err := node.Start(); err != nil {
		return err
	}
	if err := node.ConnectPeer(ctx, peer); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}
```

To send packets as well, keep the port returned by `OpenIPPort` and call `port.WriteIP(waysplice.PeerID{}, packet)`. For an unknown primary address, the node queues the first packet while it queries authenticated neighbors. [Two-node send and receive example](examples/quickstart/main.go)

For a deployment file, call `service.Start(ctx, path, service.Options{})` to run the same node as `waysplice serve` inside your process. Call `Status` to inspect the node and its bound forwarding ports, `Reload` to apply changes to path policy, credentials, and manual revocations, and `Close` to release the node. External VPN devices can provide a packet interface through `Options.OpenInterface`. On Linux, enable the management socket to query the service from another process using `service/localapi` or `waysplice status`. [Embedded service example](examples/service/main.go) · [Integration guide](docs/integration.md)

## Examples

From the repository root, run an example with a command such as `go run ./examples/relay`.

- Discover the gateway for a downstream IP or connect two peers through a relay. [Discovery](examples/discovery) · [Relay](examples/relay)
- Attach a gVisor stack, route a subnet through a gateway, or drain an anycast service while existing TCP connections finish. [Gateway](examples/gateway) · [Addressing](examples/addressing) · [Anycast](examples/anycast)
- Forward a host UDP socket to a mesh service or use a Linux TUN device for host applications. [User-space forwarding](examples/netstack) · [Linux TUN](examples/tun)
- Serve HTTPS, HTTP/3, and mesh traffic on the same port. [Port sharing](examples/portshare)
- Mount the signing workspace over HTTPS and request a renewal challenge. [Certificate service](examples/authority) · [Deployment and reverse proxy](docs/admin.md#证书服务)
- Issue a node identity through an intermediate CA, verify a grant, or run two peers using PEM files. [PKI](examples/pki) · [Two-process walkthrough](docs/quickstart.md)

## Documentation

Run `go doc gopkg.d7z.net/waysplice` for the Go API. The project guides are in Chinese.

- Run a node: [Quickstart](docs/quickstart.md) · [Deployment](docs/serve.md) · [YAML reference](docs/serve-config.md)
- Embed a node: [Go integration guide](docs/integration.md) · [Go quickstart](examples/quickstart)
- [Addressing and routing](docs/addressing.md) · [Sharing a listener](docs/portshare.md)
- Issue credentials and prepare deployment bundles. [Signing workspace](docs/admin.md) · [Offline PKI](docs/pki.md)
- [Mesh protocol and trust model](docs/mesh.md)

Development checks and commands for replaying network faults are in the project guides. [Repository conventions](AGENTS.md) · [Testing guide](docs/testing.md)

## License

Waysplice originated from Slack's Nebula project and is distributed under the MIT license. [Upstream Nebula](https://github.com/slackhq/nebula) · [MIT license](LICENSE)

The bundled yamux module is a fork of HashiCorp's yamux and uses the Mozilla Public License 2.0. [yamux license](yamux/LICENSE)
