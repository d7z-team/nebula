package service

import (
	"cmp"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"gopkg.d7z.net/nebula"
	"gopkg.d7z.net/nebula/internal/pkihttp"
	"gopkg.d7z.net/nebula/nebulagvisor"
	"gopkg.d7z.net/nebula/service/localapi"
)

func (c *config) monitor(ctx context.Context, node *nebula.Node, network *nebulagvisor.Network, r *revocations, requests <-chan managementRequest) error {
	type crlResult struct {
		source *crlSource
		data   []byte
		err    error
	}
	crls := make(chan crlResult)
	host := pkihttp.NewClient(c.hostDialer().DialContext)
	defer host.CloseIdleConnections()
	dialMesh := c.host.DialMesh
	if network != nil {
		dialMesh = network.DialContext
	} else if c.Interface.Mode == "tun" {
		dialMesh = (&net.Dialer{Control: socketControl(0, cmp.Or(c.Interface.Name, "nebula0"))}).DialContext
	}
	mesh := pkihttp.NewClient(dialMesh)
	defer mesh.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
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
				data, err := pkihttp.FetchCRL(ctx, client, s.URL)
				select {
				case crls <- crlResult{s, data, err}:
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
	var jobs []*renewalJob
	auth := &c.opts.Auth
	for _, j := range []*renewalJob{
		{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Identity}, base: c.Renewal.Identity, path: c.PKI.Cert, domain: auth.RootCA.Raw},
		{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Grant}, base: c.Renewal.Grant, path: c.PKI.Grant, domain: auth.ClusterCA.Raw},
	} {
		if j.base != "" {
			j.schedule(auth.Certificates)
			jobs = append(jobs, j)
		}
	}
	type renewalResult struct {
		requested nebula.LocalCertificates
		data      []byte
		err       error
	}
	renewed := make(chan renewalResult)
	var next *renewalJob
	var wake <-chan time.Time
	for {
		if next == nil && len(jobs) > 0 {
			for _, j := range jobs {
				if next == nil || j.NextAttempt.Before(next.NextAttempt) {
					next = j
				}
			}
			wake = time.After(time.Until(next.NextAttempt))
		}
		select {
		case <-wake:
			wake = nil
			next.Pending = true
			next.NextAttempt = time.Time{}
			job, set := next, auth.Certificates
			wg.Go(func() {
				data, err := job.fetch(ctx, host, set)
				select {
				case renewed <- renewalResult{set, data, err}:
				case <-ctx.Done():
				}
			})
		case res := <-renewed:
			next.Pending = false
			if err := next.finish(ctx, c, node, res.requested, res.data, res.err); errors.Is(err, errRestoreCredentials) {
				return err
			}
			next = nil
		case <-ctx.Done():
			return context.Cause(ctx)
		case req := <-requests:
			var report localapi.Report
			if req.reload {
				report = c.reload(ctx, node, r)
				for _, j := range jobs {
					if !j.Pending {
						j.schedule(auth.Certificates)
					}
				}
				if wake != nil {
					next, wake = nil, nil
				}
				report.Started, report.Inflight = poll(r.sources, true)
				c.logger.Printf("reload applied=%q unchanged=%q failed=%q restart_required=%q ready=%t crl_started=%d crl_inflight=%d", report.Applied, report.Unchanged, report.Failed, report.Restart, node.ControlStatus().Ready, report.Started, report.Inflight)
			}
			report.DeniedPeers = len(r.manual.peers)
			report.DeniedCertificates = len(r.manual.certificates)
			for _, source := range r.sources {
				report.CRLs = append(report.CRLs, source.status())
			}
			for _, j := range jobs {
				report.Renewals = append(report.Renewals, j.RenewalStatus)
			}
			req.reply <- report
		case <-ticks:
			poll(r.sources, false)
		case res := <-crls:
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
