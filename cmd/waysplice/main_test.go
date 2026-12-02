package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/cmd/internal/serve"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
		main()
		return
	}
	os.Exit(m.Run())
}

// Both command processes know only the hub. The first UDP request must survive
// discovery, and two TCP proxies must preserve EOF while the target writes a reply.
func TestServeProcesses(t *testing.T) {
	onLinux := runtime.GOOS == "linux"
	if onLinux {
		t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), "run"))
	}
	a, b, h := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	b.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	opts, err := demo.NodeOptions(a, b, h)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	hubListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	opts[2].Transport.TCP4 = hubListener
	opts[2].Topology.Automatic = true
	opts[2].Topology.Members = opts[2].Topology.Members[2:]
	hub, err := waysplice.New(ctx, opts[2])
	require.NoError(t, err)
	defer hub.Close()
	require.NoError(t, hub.Start())
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcp.Close()
	go func() {
		var buf [64]byte
		n, from, e := udp.ReadFrom(buf[:])
		if e == nil {
			_, _ = udp.WriteTo(buf[:n], from)
		}
	}()
	go func() {
		c, e := tcp.Accept()
		if e == nil {
			defer c.Close()
			msg, e := io.ReadAll(c)
			if e == nil {
				_, _ = c.Write(msg)
			}
		}
	}()
	exe, err := os.Executable()
	require.NoError(t, err)
	var tcpAddr, udpAddr string
	for i, forward := range []string{
		"  host_to_mesh:\n    - {protocol: udp, listen: '127.0.0.1:0', target: '[fd13::2]:8053'}\n    - {protocol: tcp, listen: '127.0.0.1:0', target: '10.13.0.200:8443'}",
		fmt.Sprintf("  mesh_to_host:\n    - {protocol: udp, listen: ':8053', target: '%s'}\n    - {protocol: tcp, listen: '10.13.0.200:8443', target: '%s'}", udp.LocalAddr(), tcp.Addr()),
	} {
		dir := t.TempDir()
		require.NoError(t, demo.WriteCredentials(dir, opts[i].Auth))
		path := filepath.Join(dir, "node.yml")
		config := fmt.Sprintf("revocation: {required: false}\nstatic_peers:\n  - tcp://%s\ntransport:\n  listen: {tcp: ['127.0.0.1:0']}\nforwards:\n%s\n", hubListener.Addr(), forward)
		config += "path_policy:\n  peers:\n    fd13::3: direct-only\n"
		if i == 1 {
			config += "anycast_ips: [10.13.0.200]\n"
		}
		var socketArgs []string
		client := localapi.Client{}
		if onLinux {
			if i == 0 {
				config += "management: true\n"
			} else {
				client.SocketPath = filepath.Join(dir, "run", "waysplice.sock")
				socketArgs = []string{"--socket", client.SocketPath}
			}
		}
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
		cmd := exec.CommandContext(ctx, exe, append([]string{"--", "serve", "-c", path}, socketArgs...)...)
		stderr, err := cmd.StderrPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		scanner := bufio.NewScanner(stderr)
		if onLinux {
			require.Eventually(t, func() bool {
				s, err := client.Status(ctx, netip.Addr{})
				return err == nil && s.Node.Ready && s.DirectNeighbors == 1
			}, 6*time.Second, 10*time.Millisecond)
			args := append([]string{"--", "status", "--json", "--ip", h.IPv4.String()}, socketArgs...)
			out, err := exec.CommandContext(ctx, exe, args...).Output()
			require.NoError(t, err)
			var view localapi.Snapshot
			require.NoError(t, json.Unmarshal(out, &view))
			require.Equal(t, opts[i].Topology.Members[i].ID, view.Node.Peer)
			require.NotNil(t, view.Destination)
			require.NotNil(t, view.Destination.Owner)
			require.Equal(t, h.ID, *view.Destination.Owner)
			require.Equal(t, &localapi.PathPolicy{Configured: "direct-only", Effective: "direct-only"}, view.Destination.PathPolicy)
			require.NotNil(t, view.Destination.Path)
			require.Equal(t, "tcp", view.Destination.Path.Transport)
			if i == 0 {
				require.Len(t, view.Forwards, 2)
				for _, f := range view.Forwards {
					require.Equal(t, "host_to_mesh", f.Direction)
					require.Equal(t, netip.MustParseAddr("127.0.0.1"), f.Listen.Addr())
					require.NotZero(t, f.Listen.Port())
					switch f.Protocol {
					case "tcp":
						require.Equal(t, "10.13.0.200:8443", f.Target.String())
						tcpAddr = f.Listen.String()
					case "udp":
						require.Equal(t, "[fd13::2]:8053", f.Target.String())
						udpAddr = f.Listen.String()
					}
				}
			} else {
				var mesh []string
				for _, f := range view.Forwards {
					require.Equal(t, "mesh_to_host", f.Direction)
					mesh = append(mesh, fmt.Sprintf("%s %s -> %s", f.Protocol, f.Listen, f.Target))
				}
				require.ElementsMatch(t, []string{
					"udp 10.13.0.2:8053 -> " + udp.LocalAddr().String(),
					"udp [fd13::2]:8053 -> " + udp.LocalAddr().String(), "tcp 10.13.0.200:8443 -> " + tcp.Addr().String(),
				}, mesh)
			}
		} else {
			// These platforms expose process diagnostics through stderr.
			ready, connected := false, false
			for scanner.Scan() {
				line := scanner.Text()
				if i == 0 && strings.HasPrefix(line, "forward ") {
					fields := strings.Fields(line)
					if fields[1] == "tcp" {
						tcpAddr = fields[2]
					} else {
						udpAddr = fields[2]
					}
				}
				t.Log(line)
				ready = ready || strings.HasPrefix(line, "ready ")
				connected = connected || strings.HasPrefix(line, "connected "+h.ID.String()+" at ")
				if ready && connected {
					break
				}
			}
			require.True(t, ready && connected, "process must register its own entrypoint path before its first lookup")
		}
		go func() {
			for scanner.Scan() {
			}
		}()
	}
	require.Eventually(t, func() bool {
		_, aliceReady := hub.PreferredPath(a.ID)
		_, bobReady := hub.PreferredPath(b.ID)
		return aliceReady && bobReady
	}, 4*time.Second, 5*time.Millisecond)
	for _, trial := range []struct{ network, address string }{{"udp", udpAddr}, {"tcp", tcpAddr}} {
		c, err := net.DialTimeout(trial.network, trial.address, 3*time.Second)
		require.NoError(t, err)
		defer c.Close()
		require.NoError(t, c.SetDeadline(time.Now().Add(6*time.Second)))
		msg := []byte("a single request")
		_, err = c.Write(msg)
		require.NoError(t, err)
		if half, ok := c.(*net.TCPConn); ok {
			require.NoError(t, half.CloseWrite())
		}
		reply := make([]byte, len(msg))
		_, err = io.ReadFull(c, reply)
		require.NoError(t, err)
		require.Equal(t, msg, reply)
	}
}

func TestServeCheckConfiguration(t *testing.T) {
	dir := t.TempDir()
	host := demo.NewHost(1)
	opts, err := demo.NodeOptions(host)
	require.NoError(t, err)
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	minimal, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "minimal.yml"))
	require.NoError(t, err)
	// A dry run validates the configuration even when the requested port is busy.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	config := fmt.Appendf(minimal, "\ntransport: {listen: {tcp: ['%s']}}\n", listener.Addr())
	require.NoError(t, os.WriteFile(path, config, 0o600))
	require.NoError(t, serve.Run(t.Context(), []string{"-check", "-c", path}, io.Discard))

	for _, tc := range []struct{ body, want string }{
		{"static_peers: [tcp://127.0.0.1:0]", "static_peers"},
		{"forwards: {host_to_mesh: [{protocol: udp, listen: '127.0.0.1:5300', target: '[fd13::2%eth0]:53'}]}", "invalid service"},
		{"interface: {mode: kernel}", "unknown mode"},
		{"pki: {renew: {identity: [http://invalid.test]}}", "pki.renew"},
		{"transport: {lstn: {}}", "field lstn"},
		{"static_peers: []\n---\n{}", "single YAML document"},
		{"routes: {advertise: [192.0.2.0/24]}", "outside local grant"},
		{"forwards: {host_to_mesh: [{protocol: tcp, listen: '0.0.0.0:8800', target: '10.13.0.2:80'}, {protocol: tcp, listen: '127.0.0.1:8800', target: '10.13.0.2:81'}]}", "duplicate"},
	} {
		require.NoError(t, os.WriteFile(path, []byte(tc.body), 0o600))
		err := serve.Run(t.Context(), []string{"-check", "-c", path}, io.Discard)
		require.ErrorContains(t, err, tc.want)
	}
	foreign, _, err := demo.NewIssuers()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pki", "root.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: foreign.Chain[0].Raw}), 0o600))
	require.NoError(t, os.WriteFile(path, minimal, 0o600))
	require.ErrorContains(t, serve.Run(t.Context(), []string{"-check", "-c", path}, io.Discard), "cluster CA signature")
}
