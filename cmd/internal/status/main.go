// Package status queries a running mesh node.
package status

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/service/localapi"
)

func format(s localapi.Snapshot) string {
	var b strings.Builder
	authorizedUntil := "none"
	if !s.Node.AuthorizedUntil.IsZero() {
		authorizedUntil = s.Node.AuthorizedUntil.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "Peer: %s\nIPv4: %s  IPv6: %s\nCredentials ready: %t  Authorized until: %s\nDirect neighbors: %d  Direct paths: %d  Relay paths: %d\nTransit enabled: %t  Transit circuits: %d  Draining: %t\n",
		s.Node.Peer, s.Addresses.IPv4, s.Addresses.IPv6, s.Node.Ready, authorizedUntil, s.DirectNeighbors, s.DirectPaths, s.RelayPaths, s.Relay.Enabled, s.Relay.TransitCircuits, s.Relay.Draining)
	fmt.Fprintf(&b, "Node serial: %s  Grant serial: %s\nManual revocations: %d peers, %d certificates\n", s.Node.NodeSerial, s.Node.GrantSerial, s.DeniedPeers, s.DeniedCertificates)
	fmt.Fprintf(&b, "Node expires: %s  Grant expires: %s\n", s.Node.NodeExpires.UTC().Format(time.RFC3339), s.Node.GrantExpires.UTC().Format(time.RFC3339))
	for _, r := range s.Renewals {
		fmt.Fprintf(&b, "Renewal %s: state=%s pending=%t", r.Role, r.State, r.Pending)
		if r.URL != "" {
			fmt.Fprintf(&b, " url=%s", r.URL)
		}
		if !r.NextAttempt.IsZero() {
			fmt.Fprintf(&b, " next_attempt=%s", r.NextAttempt.UTC().Format(time.RFC3339))
		}
		if r.LastError != "" {
			fmt.Fprintf(&b, " last_error=%q", r.LastError)
		}
		b.WriteByte('\n')
	}
	for _, f := range s.Forwards {
		fmt.Fprintf(&b, "Forward %s %s: %s -> %s\n", f.Direction, f.Protocol, f.Listen, f.Target)
	}
	for _, crl := range s.CRLs {
		fmt.Fprintf(&b, "CRL %s (%s): state=%s pending=%t", crl.URL, crl.Issuer, crl.State, crl.Pending)
		if crl.Number != "" {
			fmt.Fprintf(&b, " number=%s entries=%d next_update=%s", crl.Number, crl.Entries, crl.NextUpdate.UTC().Format(time.RFC3339))
		}
		if crl.LastError != "" {
			fmt.Fprintf(&b, " last_error=%q", crl.LastError)
		}
		b.WriteByte('\n')
	}
	for family, reason := range s.Node.ListenerErrors {
		fmt.Fprintf(&b, "Listener %s: %s\n", family, reason)
	}
	if d := s.Destination; d != nil {
		fmt.Fprintf(&b, "Destination: %s (%s)\n", d.IP, d.Kind)
		if d.Route != nil {
			gateway := "auto"
			if d.Route.Via.IsValid() {
				gateway = d.Route.Via.String()
			}
			fmt.Fprintf(&b, "Route: %s via %s\n", d.Route.Prefix, gateway)
		}
		if d.Gateway != nil {
			fmt.Fprintf(&b, "Discovered gateway: %s\n", d.Gateway)
		}
		if d.Owner != nil {
			fmt.Fprintf(&b, "Owner: %s\n", d.Owner)
		}
		if p := d.PathPolicy; p != nil {
			fmt.Fprintf(&b, "Path policy: %s", p.Configured)
			if p.Effective != "" && p.Effective != p.Configured {
				fmt.Fprintf(&b, " (effective: %s)", p.Effective)
			}
			b.WriteByte('\n')
		}
		switch {
		case d.Path != nil:
			fmt.Fprintf(&b, "Preferred path: %s", d.Path.Transport)
			if d.Path.Transport == "relay" {
				fmt.Fprintf(&b, " %v", d.Path.Circuit)
			} else {
				fmt.Fprintf(&b, " %s", d.Path.Endpoint)
			}
			b.WriteByte('\n')
		case d.Owner != nil && *d.Owner == s.Node.Peer:
			b.WriteString("Delivery: local\n")
		case d.Owner != nil || d.Gateway != nil:
			b.WriteString("Preferred path: no established path\n")
		case d.Kind == "primary":
			b.WriteString("Preferred path: peer not discovered\n")
		case d.Kind == "downstream":
			b.WriteString("Discovered gateway: none\n")
		}
		for _, o := range d.Observations {
			fmt.Fprintf(&b, "Observation: %s %s %s %s\n", o.Source, o.Decision, o.Peer, o.Prefix)
		}
	}
	return b.String()
}

// Run queries the live process over its management socket.
func Run(ctx context.Context, args []string, out, diagnostics io.Writer) error {
	f := flag.NewFlagSet("waysplice status", flag.ContinueOnError)
	f.SetOutput(diagnostics)
	socket := f.String("socket", localapi.DefaultSocket(), "local management socket")
	ip := f.String("ip", "", "inspect a destination IP")
	asJSON := f.Bool("json", false, "print JSON")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments to status")
	}
	var addr netip.Addr
	if *ip != "" {
		var err error
		addr, err = netip.ParseAddr(*ip)
		if err != nil {
			return err
		}
	}
	client := localapi.Client{SocketPath: *socket}
	s, err := client.Status(ctx, addr)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(s)
	}
	_, err = io.WriteString(out, format(s))
	return err
}
