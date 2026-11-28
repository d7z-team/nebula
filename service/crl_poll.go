package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/nebulagvisor"
	"gopkg.d7z.net/nebula/service/localapi"
)

func crlClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: dial, IdleConnTimeout: 30 * time.Second}, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetchCRL(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	const limit = 16 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if len(data) > limit {
		return nil, errors.New("CRL exceeds 16 MiB")
	}
	return data, err
}

func (c *config) monitor(ctx context.Context, node *nebula.Node, network *nebulagvisor.Network, r *revocations, requests <-chan managementRequest) error {
	type result struct {
		source *crlSource
		data   []byte
		err    error
	}
	results := make(chan result)
	host := crlClient(c.hostDialer().DialContext)
	defer host.CloseIdleConnections()
	dialMesh := c.host.DialMesh
	if network != nil {
		dialMesh = network.DialContext
	} else if c.Interface.Mode == "tun" {
		dialMesh = (&net.Dialer{Control: socketControl(0, cmp.Or(c.Interface.Name, "nebula0"))}).DialContext
	}
	mesh := crlClient(dialMesh)
	defer mesh.CloseIdleConnections()
	var wg sync.WaitGroup
	defer wg.Wait()
	poll := func(sources []*crlSource, onReload bool) (started, inflight int) {
		for _, s := range sources {
			s.reportResult = s.reportResult || onReload
			if s.pending {
				inflight++
				continue
			}
			client := host
			if s.Via == "mesh" {
				client = mesh
			}
			started++
			s.pending = true
			wg.Go(func() {
				data, err := fetchCRL(ctx, client, s.URL)
				select {
				case results <- result{s, data, err}:
				case <-ctx.Done():
				}
			})
		}
		return started, inflight
	}
	var ticks <-chan time.Time
	if len(r.sources) > 0 {
		ticker := time.NewTicker(c.Revocation.Interval)
		defer ticker.Stop()
		ticks = ticker.C
		poll(r.initialPoll, false)
		r.initialPoll = nil
	}
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case req := <-requests:
			var report localapi.Report
			if req.reload {
				report = c.reload(ctx, node, r)
				report.Started, report.Inflight = poll(r.sources, true)
				c.logger.Printf("reload applied=%q unchanged=%q failed=%q restart_required=%q ready=%t crl_started=%d crl_inflight=%d", report.Applied, report.Unchanged, report.Failed, report.Restart, node.ControlStatus().Ready, report.Started, report.Inflight)
			}
			report.DeniedPeers = len(r.manual.peers)
			report.DeniedCertificates = len(r.manual.certificates)
			for _, source := range r.sources {
				crl := localapi.CRLStatus{Issuer: source.Issuer, URL: source.URL, Via: source.Via, State: source.state(), LastError: source.lastError, Pending: source.pending, Accepted: source.accepted}
				if source.current != nil {
					crl.Entries = len(source.policy.serials)
					crl.Number = source.current.Number.String()
					crl.NextUpdate = source.current.NextUpdate
				}
				report.CRLs = append(report.CRLs, crl)
			}
			req.reply <- report
		case <-ticks:
			poll(r.sources, false)
		case res := <-results:
			s := res.source
			s.pending = false
			err := res.err
			before := s.current
			if err == nil {
				err = s.install(res.data, false)
			}
			s.lastError = ""
			if err != nil {
				s.lastError = err.Error()
				c.logger.Printf("CRL %s update failed: %v", s.URL, err)
			} else if before != s.current {
				c.logger.Printf("CRL %s accepted number %s", s.URL, s.current.Number)
				if r.publish() {
					if err := node.Revalidate(ctx); err != nil {
						c.logger.Printf("revalidate revocations: %v", err)
					} else {
						c.logger.Printf("revocations applied; ready=%t", node.ControlStatus().Ready)
					}
				}
			} else if s.reportResult {
				c.logger.Printf("CRL %s unchanged at number %s", s.URL, s.current.Number)
			}
			s.reportResult = false
		}
	}
}
