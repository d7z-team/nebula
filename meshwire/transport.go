// Package meshwire defines the TLS protocol identifier and the shared UDP socket contract for mesh transports.
package meshwire

import (
	"errors"
	"net"

	"github.com/quic-go/quic-go"
)

// ALPN is the default TLS application protocol identifier for mesh connections.
const ALPN = "waysplice-mesh"

// ResolveALPN returns ALPN for an empty identifier. A custom identifier may
// contain up to 255 bytes, as specified by RFC 7301.
func ResolveALPN(id string) (string, error) {
	if id == "" {
		return ALPN, nil
	}
	if len(id) > 255 {
		return "", errors.New("ALPN identifier exceeds 255 bytes")
	}
	return id, nil
}

// SharedSocket is the mesh branch of a shared UDP socket.
type SharedSocket interface {
	net.PacketConn
	// ConfigureMeshQUIC sets up packet routing for the transport and config.
	// The node calls it before using either for listening or dialing.
	ConfigureMeshQUIC(*quic.Transport, *quic.Config)
}
