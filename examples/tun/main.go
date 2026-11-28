// Command tun connects a Linux host TCP socket to a mesh service using a TUN device.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/examples/demo"
	"gopkg.d7z.net/nebula/nebulagvisor"
	"gopkg.d7z.net/nebula/nebulatun"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes, err := demo.NewNodes(ctx, "udp", demo.NewHost(1), demo.NewHost(2))
	if err != nil {
		return err
	}
	for _, n := range nodes {
		defer n.Close()
	}
	device, err := nebulatun.Open(nodes[0], nebulatun.Options{Name: "mesh-demo"})
	if err != nil {
		return err
	}
	defer device.Close()
	service, err := nebulagvisor.NewNetwork(nodes[1], nebulagvisor.Options{}, nebula.RouteTable{})
	if err != nil {
		return err
	}
	defer service.Close()
	for _, n := range nodes {
		if err := n.Start(); err != nil {
			return err
		}
	}
	done := make(chan error, 1)
	go func() { done <- device.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; result == nil && !errors.Is(err, context.Canceled) {
			result = err
		}
	}()
	l, err := service.ListenTCP(netip.AddrPortFrom(nodes[1].Addresses().IPv6, 8443))
	if err != nil {
		return err
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.WriteString(c, "hello from the mesh\n")
		}
	}()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp6", l.Addr().String())
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	b, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	fmt.Print(string(b))
	return nil
}
