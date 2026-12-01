package guest

import (
	"context"
	"errors"
	"sync"

	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/link"
)

// OpenEgress implements StreamOpener for guest.Proxy by opening a KindEgress
// stream over the guest-to-supervisor link.
func (r *runner) OpenEgress(ctx context.Context, hdr egress.StreamHeader) (*link.Stream, error) {
	sess := r.currentSess()
	if sess == nil {
		return nil, errors.New("guest: supervisor link is not connected")
	}
	return sess.Open(ctx, link.KindEgress, hdr)
}

// OpenDNS implements DNSOpener for guest.DNSStub by opening a KindDNS stream
// over the guest-to-supervisor link.
func (r *runner) OpenDNS(ctx context.Context) (*link.Stream, error) {
	sess := r.currentSess()
	if sess == nil {
		return nil, errors.New("guest: supervisor link is not connected")
	}
	return sess.Open(ctx, link.KindDNS, nil)
}

type loopbackServices struct {
	proxy       *Proxy
	dns         *DNSStub
	transparent *TransparentProxy
}

func startLoopbackServices(ctx context.Context, r *runner, opts RunOptions, wg *sync.WaitGroup) (*loopbackServices, error) {
	svc := &loopbackServices{}
	if opts.Proxy {
		px, err := ListenProxy(ctx, r, opts.ProxyAddrs...)
		if err != nil {
			return nil, err
		}
		svc.proxy = px
	}
	if opts.DNS || opts.DNSAddr != "" {
		dns, err := ListenDNS(ctx, r, opts.DNSAddr)
		if err != nil {
			svc.close()
			return nil, err
		}
		svc.dns = dns
	}
	if opts.Transparent || opts.TransparentAddr != "" {
		addr := opts.TransparentAddr
		if addr == "" {
			addr = transparentListenAddr(opts.Docker)
		}
		tp, err := ListenTransparent(ctx, r, addr)
		if err != nil {
			svc.close()
			return nil, err
		}
		svc.transparent = tp
	}

	if svc.proxy != nil {
		px := svc.proxy
		wg.Add(1)
		go func() {
			defer wg.Done()
			px.Serve(ctx)
		}()
	}
	if svc.dns != nil {
		dns := svc.dns
		if opts.OnDNSReady != nil {
			opts.OnDNSReady(dns.Addr(), dns.TCPAddr())
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			dns.Serve(ctx)
		}()
	}
	if svc.transparent != nil {
		tp := svc.transparent
		if opts.OnTransparentReady != nil {
			opts.OnTransparentReady(tp.Addr())
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			tp.Serve(ctx)
		}()
	}
	return svc, nil
}

func (s *loopbackServices) close() {
	if s == nil {
		return
	}
	if s.proxy != nil {
		_ = s.proxy.Close()
	}
	if s.dns != nil {
		_ = s.dns.Close()
	}
	if s.transparent != nil {
		_ = s.transparent.Close()
	}
}
