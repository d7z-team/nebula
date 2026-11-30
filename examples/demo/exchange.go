package demo

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"

	"gopkg.d7z.net/waysplice"
)

// ExchangeIPv6 sends a request to the selected identity through the client IP
// port, then sends a reply from the server and checks it at the client.
func ExchangeIPv6(ctx context.Context, client, server *waysplice.Node, target waysplice.PeerID) error {
	inboxA, inboxB := make(chan []byte, 1), make(chan []byte, 1)
	receive := func(inbox chan<- []byte) func(waysplice.PeerID, []byte) {
		return func(_ waysplice.PeerID, packet []byte) {
			select {
			case inbox <- bytes.Clone(packet):
			case <-ctx.Done():
			}
		}
	}
	portA, err := client.OpenIPPort(waysplice.IPPortOptions{Deliver: receive(inboxA)})
	if err != nil {
		return err
	}
	defer portA.Close()
	portB, err := server.OpenIPPort(waysplice.IPPortOptions{Deliver: receive(inboxB)})
	if err != nil {
		return err
	}
	defer portB.Close()
	exchange := func(port *waysplice.IPPort, inbox <-chan []byte, src, dest netip.Addr, dst waysplice.PeerID, body string) error {
		packet := make([]byte, 40+len(body))
		packet[0], packet[6], packet[7] = 0x60, 253, 64 // Experimental IPv6 next header.
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(body)))
		copy(packet[8:24], src.AsSlice())
		copy(packet[24:40], dest.AsSlice())
		copy(packet[40:], body)
		if err := port.WriteIP(dst, packet); err != nil {
			return err
		}
		select {
		case got := <-inbox:
			if !bytes.Equal(got, packet) {
				return fmt.Errorf("unexpected packet at %s", dst)
			}
		case <-ctx.Done():
			return fmt.Errorf("wait for %q at %s: %w", body, dst, ctx.Err())
		}
		return nil
	}
	if err := exchange(portA, inboxB, client.Addresses().IPv6, server.Addresses().IPv6, target, "request"); err != nil {
		return err
	}
	return exchange(portB, inboxA, server.Addresses().IPv6, client.Addresses().IPv6, client.ID(), "reply")
}
