package localapi

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/service/internal/localsocket"
)

// Package builds can set defaultSocketPath with a linker flag.
var defaultSocketPath string

// DefaultSocket returns the build's configured socket or the current user's management socket.
func DefaultSocket() string {
	if defaultSocketPath != "" {
		return defaultSocketPath
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(os.TempDir(), fmt.Sprintf("waysplice-%d", os.Geteuid()))
	}
	return filepath.Join(dir, "waysplice.sock")
}

// Client manages a running service on a private Linux Unix socket.
// The zero value uses DefaultSocket. A Client is safe for concurrent use.
type Client struct{ SocketPath string }

func (c Client) request(ctx context.Context, method, resource, body string, result any) error {
	path := cmp.Or(c.SocketPath, DefaultSocket())
	if err := localsocket.CheckDir(path, false); err != nil {
		return fmt.Errorf("management %s: %w", path, err)
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	client := http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+resource, strings.NewReader(body))
	if err != nil {
		return err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("management %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("management %s: %s: %s", path, resp.Status, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(resp.Body).Decode(result)
}

// Status returns node diagnostics, optionally including an IP destination.
func (c Client) Status(ctx context.Context, ip netip.Addr) (Snapshot, error) {
	path := "/status"
	if ip.IsValid() {
		if ip.Zone() != "" || ip.Is4In6() {
			return Snapshot{}, fmt.Errorf("invalid mesh address %s", ip)
		}
		path += "?ip=" + ip.String()
	}
	var result Snapshot
	err := c.request(ctx, http.MethodGet, path, "", &result)
	return result, err
}

// Paths lists established paths.
func (c Client) Paths(ctx context.Context) ([]waysplice.PathStatus, error) {
	var result []waysplice.PathStatus
	err := c.request(ctx, http.MethodGet, "/paths", "", &result)
	return result, err
}

// Reload rereads path policy, credentials and manual revocations and reports settings that require a restart.
func (c Client) Reload(ctx context.Context) (Report, error) {
	var result Report
	err := c.request(ctx, http.MethodPost, "/reload", "", &result)
	return result, err
}

// SetRelayDraining controls admission of new transit circuits.
func (c Client) SetRelayDraining(ctx context.Context, enabled bool) (waysplice.RelayStatus, error) {
	var result waysplice.RelayStatus
	err := c.request(ctx, http.MethodPut, "/relay/drain", `{"enabled":`+strconv.FormatBool(enabled)+"}", &result)
	return result, err
}
