// Command netstack maps a host UDP socket to a mesh service without a TUN device.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/portmap"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	nodes, err := demo.NewNodes(ctx, "udp", demo.NewHost(1), demo.NewHost(2))
	if err != nil {
		return err
	}
	var nets []*waysplicegvisor.Network
	for _, n := range nodes {
		defer n.Close()
		network, err := waysplicegvisor.NewNetwork(n, waysplicegvisor.Options{}, waysplice.RouteTable{})
		if err != nil {
			return err
		}
		defer network.Close()
		nets = append(nets, network)
		if err := n.Start(); err != nil {
			return err
		}
	}
	service := netip.AddrPortFrom(nodes[1].Addresses().IPv6, 8053)
	echo, err := nets[1].ListenUDP(service)
	if err != nil {
		return err
	}
	defer echo.Close()
	go func() {
		var b [256]byte
		n, from, err := echo.ReadFrom(b[:])
		if err == nil {
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- portmap.ServeUDP(ctx, listener, func(ctx context.Context) (net.Conn, error) { return nets[0].DialContext(ctx, "udp6", service.String()) }, portmap.UDPOptions{})
	}()
	defer func() {
		cancel()
		if err := <-done; result == nil && !errors.Is(err, context.Canceled) {
			result = err
		}
	}()
	client, err := net.Dial("udp4", listener.LocalAddr().String())
	if err != nil {
		return err
	}
	defer client.Close()
	deadline, _ := ctx.Deadline()
	if err := client.SetDeadline(deadline); err != nil {
		return err
	}
	request := []byte("mesh echo")
	if _, err = client.Write(request); err != nil {
		return err
	}
	var reply [256]byte
	n, err := client.Read(reply[:])
	if err != nil {
		return err
	}
	if !bytes.Equal(reply[:n], request) {
		return fmt.Errorf("unexpected reply %q", reply[:n])
	}
	fmt.Printf("UDP %s -> %s: %s\n", listener.LocalAddr(), service, reply[:n])
	return nil
}
