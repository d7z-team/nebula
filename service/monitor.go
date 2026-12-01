package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func (c *config) monitor(ctx context.Context, node *waysplice.Node, r *trustPolicy, requests <-chan managementRequest) error {
	host := pkihttp.NewClient(c.hostDialer().DialContext)
	defer host.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var jobs []*renewalJob
	auth := &c.opts.Auth
	for _, j := range []*renewalJob{
		{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Identity}, base: c.PKI.Renew[pkihttp.Identity], path: c.PKI.Cert, domain: auth.RootCA.Raw},
		{RenewalStatus: localapi.RenewalStatus{Role: pkihttp.Grant}, base: c.PKI.Renew[pkihttp.Grant], path: c.PKI.Grant, domain: auth.ClusterCA.Raw},
	} {
		if j.base != "" {
			j.schedule(auth.Certificates)
			jobs = append(jobs, j)
		}
	}
	type renewalResult struct {
		requested waysplice.LocalCertificates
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
				c.logger.Printf("reload applied=%q unchanged=%q failed=%q restart_required=%q ready=%t", report.Applied, report.Unchanged, report.Failed, report.Restart, node.ControlStatus().Ready)
				for _, j := range jobs {
					if !j.Pending {
						j.schedule(auth.Certificates)
					}
				}
				if wake != nil {
					next, wake = nil, nil
				}
			}
			list := r.active.Load()
			report.DeniedPeers = len(list.peers)
			report.DeniedCertificates = len(list.certificates)
			report.CRLs = node.RevocationStatus()
			for _, j := range jobs {
				report.Renewals = append(report.Renewals, j.RenewalStatus)
			}
			req.reply <- report
		}
	}
}
