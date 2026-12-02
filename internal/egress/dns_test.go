package egress

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildTestDNSQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parseDNSResponse(t *testing.T, raw []byte) (dnsmessage.Header, []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		t.Fatalf("parse DNS response: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skip questions: %v", err)
	}
	ans, err := p.AllAnswers()
	if err != nil {
		t.Fatalf("read answers: %v", err)
	}
	return hdr, ans
}

type countingResolver struct {
	calls atomic.Int32
	ips   map[string][]netip.Addr
}

func (r *countingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return r.ips[host], nil
}

func TestDNSRealModePolicyAndSuppression(t *testing.T) {
	eng, err := NewEngine(Config{
		Agent:   "claude",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{
			Allow: []string{"rebind-private.example"},
			Deny:  []string{"github.com"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	res := &countingResolver{ips: map[string][]netip.Addr{
		"registry.npmjs.org":     {ip4(104, 16, 2, 34), netip.MustParseAddr("2606:4700::6810:222")},
		"rebind-private.example": {ip4(169, 254, 169, 254)},
	}}
	sd := &SafeDialer{Addrs: ap, Engine: eng, Resolver: res}
	h := NewDNSHandler(DNSOptions{Engine: eng, Addrs: ap, Dialer: sd, Mode: DNSModeReal})

	// 1. Disallowed host gets NXDOMAIN with ZERO upstream lookups.
	q := buildTestDNSQuery(t, 1, "example.com.", dnsmessage.TypeA)
	rawResp, err := h.Handle(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans := parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 {
		t.Errorf("disallowed host: rcode=%v answers=%d, want NXDOMAIN and 0 answers", hdr.RCode, len(ans))
	}
	if res.calls.Load() != 0 {
		t.Errorf("upstream resolver called %d times for disallowed host, want 0", res.calls.Load())
	}

	// 2. Denied host overriding balanced preset gets NXDOMAIN with ZERO upstream lookups.
	q = buildTestDNSQuery(t, 2, "github.com.", dnsmessage.TypeA)
	rawResp, err = h.Handle(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError || res.calls.Load() != 0 {
		t.Errorf("denied host: rcode=%v calls=%d, want NXDOMAIN and 0 calls", hdr.RCode, res.calls.Load())
	}

	// 3. HTTPS (65) and SVCB (64) get empty NOERROR with ZERO upstream lookups.
	for _, qt := range []dnsmessage.Type{typeHTTPS, typeSVCB} {
		q = buildTestDNSQuery(t, 3, "registry.npmjs.org.", qt)
		rawResp, err = h.Handle(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		hdr, ans = parseDNSResponse(t, rawResp)
		if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 0 || res.calls.Load() != 0 {
			t.Errorf("type %d: rcode=%v ans=%d calls=%d, want empty NOERROR and 0 calls", qt, hdr.RCode, len(ans), res.calls.Load())
		}
	}

	// 4. TXT query on allowed name gets empty NOERROR with ZERO upstream lookups.
	q = buildTestDNSQuery(t, 4, "registry.npmjs.org.", dnsmessage.TypeTXT)
	rawResp, err = h.Handle(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 0 || res.calls.Load() != 0 {
		t.Errorf("TXT: rcode=%v ans=%d calls=%d, want empty NOERROR and 0 calls", hdr.RCode, len(ans), res.calls.Load())
	}

	// 5. Allowed host resolves real A and AAAA records.
	q = buildTestDNSQuery(t, 5, "registry.npmjs.org.", dnsmessage.TypeA)
	rawResp, err = h.Handle(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("allowed A: rcode=%v ans=%d, want NOERROR and 1 answer", hdr.RCode, len(ans))
	}
	aBody, ok := ans[0].Body.(*dnsmessage.AResource)
	if !ok || netip.AddrFrom4(aBody.A) != ip4(104, 16, 2, 34) {
		t.Errorf("A answer = %+v, want 104.16.2.34", ans[0].Body)
	}

	q = buildTestDNSQuery(t, 6, "registry.npmjs.org.", dnsmessage.TypeAAAA)
	rawResp, err = h.Handle(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("allowed AAAA: rcode=%v ans=%d, want NOERROR and 1 answer", hdr.RCode, len(ans))
	}

	// 6. Allowed host that resolves to metadata IP is refused (NXDOMAIN).
	q = buildTestDNSQuery(t, 7, "rebind-private.example.", dnsmessage.TypeA)
	rawResp, err = h.Handle(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 {
		t.Errorf("metadata-resolving host: rcode=%v ans=%d, want NXDOMAIN", hdr.RCode, len(ans))
	}
}

func TestDNSSyntheticMode(t *testing.T) {
	eng, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := &countingResolver{}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := NewDNSHandler(DNSOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Engine: eng, Resolver: res},
		Mode:   DNSModeSynthetic,
	})

	// Unknown host under unknown=deny gets NXDOMAIN with zero upstream queries.
	rawResp, err := h.Handle(context.Background(), buildTestDNSQuery(t, 10, "unknown.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Errorf("synthetic unknown=deny: rcode=%v, want NXDOMAIN", hdr.RCode)
	}

	// Allowed host gets a stable synthetic IP in 198.18.0.0/15 without querying upstream.
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 11, "registry.npmjs.org.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans := parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("synthetic allowed: rcode=%v ans=%d", hdr.RCode, len(ans))
	}
	synthIP := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)
	synthPrefix := netip.MustParsePrefix("198.18.0.0/15")
	if !synthPrefix.Contains(synthIP) {
		t.Errorf("synthetic IP %s outside 198.18.0.0/15", synthIP)
	}
	if mapped, ok := h.LookupSynthetic(synthIP); !ok || mapped != "registry.npmjs.org" {
		t.Errorf("LookupSynthetic(%s) = %q, %v; want registry.npmjs.org", synthIP, mapped, ok)
	}
	if res.calls.Load() != 0 {
		t.Errorf("synthetic mode called upstream resolver %d times, want 0", res.calls.Load())
	}

	// Under unknown=allow, unknown name gets a synthetic IP with zero upstream queries.
	if err := eng.Reload(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAllow},
	}); err != nil {
		t.Fatal(err)
	}
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 12, "newsite.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 || res.calls.Load() != 0 {
		t.Errorf("synthetic unknown=allow: rcode=%v ans=%d calls=%d", hdr.RCode, len(ans), res.calls.Load())
	}

	// Under unknown=ask (P2.1 acceptance): unknown name gets a synthetic IP
	// with zero upstream queries, while explicit deny and lock still get
	// NXDOMAIN with zero upstream queries.
	if err := eng.Reload(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Deny:    []string{"denied.example"},
			Unknown: UnknownAsk,
		},
		Lock: LockConfig{Deny: []string{"locked.example"}},
	}); err != nil {
		t.Fatal(err)
	}
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 13, "askme.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 || res.calls.Load() != 0 {
		t.Fatalf("synthetic unknown=ask: rcode=%v ans=%d calls=%d", hdr.RCode, len(ans), res.calls.Load())
	}
	askIP := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)
	if !synthPrefix.Contains(askIP) {
		t.Errorf("synthetic ask IP %s outside 198.18.0.0/15", askIP)
	}
	if mapped, ok := h.LookupSynthetic(askIP); !ok || mapped != "askme.example" {
		t.Errorf("LookupSynthetic(%s) = %q, %v; want askme.example", askIP, mapped, ok)
	}
	// Transparent flow decision for askme.example must still refuse with unknown:ask.
	if dec := eng.Decide(Request{Host: "askme.example", Port: 443}); dec.Action != ActionDeny || dec.Rule != "unknown:ask" {
		t.Errorf("Decide(askme.example) under unknown=ask = %+v, want deny unknown:ask", dec)
	}
	for _, blocked := range []string{"denied.example.", "locked.example."} {
		rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 14, blocked, dnsmessage.TypeA))
		if err != nil {
			t.Fatal(err)
		}
		hdr, ans = parseDNSResponse(t, rawResp)
		if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 || res.calls.Load() != 0 {
			t.Errorf("synthetic unknown=ask blocked %s: rcode=%v ans=%d calls=%d", blocked, hdr.RCode, len(ans), res.calls.Load())
		}
	}

	// Real mode under unknown=ask still returns NXDOMAIN with zero upstream queries.
	hReal := NewDNSHandler(DNSOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Engine: eng, Resolver: res},
		Mode:   DNSModeReal,
	})
	rawResp, err = hReal.Handle(context.Background(), buildTestDNSQuery(t, 15, "askme-real.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 || res.calls.Load() != 0 {
		t.Errorf("real unknown=ask: rcode=%v ans=%d calls=%d, want NXDOMAIN and 0 calls", hdr.RCode, len(ans), res.calls.Load())
	}
}

func TestDNSRefusesNonINClassAndCapsAnswers(t *testing.T) {
	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetBalanced}})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	many := make([]netip.Addr, 0, 24)
	for i := range 24 {
		many = append(many, ip4(93, 184, 216, byte(10+i)))
	}
	res := &countingResolver{ips: map[string][]netip.Addr{"registry.npmjs.org": many}}
	h := NewDNSHandler(DNSOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Engine: eng, Resolver: res},
		Mode:   DNSModeReal,
	})

	// Chaos class query (version.bind TXT) must be refused with zero upstream lookups.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 99, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("version.bind."),
		Type:  dnsmessage.TypeTXT,
		Class: dnsmessage.ClassCHAOS,
	})
	rawChaos, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	rawResp, err := h.Handle(context.Background(), rawChaos)
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans := parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeRefused || len(ans) != 0 || res.calls.Load() != 0 {
		t.Errorf("CHAOS query: rcode=%v ans=%d calls=%d, want REFUSED and 0 calls", hdr.RCode, len(ans), res.calls.Load())
	}

	// Many upstream IPs are capped to maxDNSAnswerRecords so UDP answers stay compact.
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 100, "registry.npmjs.org.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != maxDNSAnswerRecords {
		t.Errorf("capped A response: rcode=%v ans=%d, want %d", hdr.RCode, len(ans), maxDNSAnswerRecords)
	}
}

func FuzzDNSHandle(f *testing.F) {
	eng, _ := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetBalanced}})
	ap, _ := NewAddressPolicyWithHosts(nil)
	h := NewDNSHandler(DNSOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Engine: eng, Resolver: &countingResolver{}},
		Mode:   DNSModeSynthetic,
	})
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1})
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xff})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = h.Handle(context.Background(), data)
	})
}

func TestDNSServeStreamCancelsAndTimesOutStalledPeer(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetBalanced}})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := NewDNSHandler(DNSOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Engine: eng, Resolver: &countingResolver{}},
		Mode:   DNSModeSynthetic,
	})

	// 1. Context cancellation must unblock ServeStream immediately on a silent peer.
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeStream(ctx, serverConn)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ServeStream blocked indefinitely after context cancellation")
	}

	// 2. Per-stream deadline must unblock ServeStream even without context cancel.
	hShort := NewDNSHandler(DNSOptions{
		Engine:        eng,
		Addrs:         ap,
		Dialer:        &SafeDialer{Addrs: ap, Engine: eng, Resolver: &countingResolver{}},
		Mode:          DNSModeSynthetic,
		StreamTimeout: 50 * time.Millisecond,
	})
	clientConn2, serverConn2 := net.Pipe()
	defer func() { _ = clientConn2.Close() }()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		hShort.ServeStream(context.Background(), serverConn2)
	}()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("ServeStream blocked past StreamTimeout on silent peer")
	}
}

func TestDNSRealModePortAgnosticIPPolicy(t *testing.T) {
	t.Parallel()

	lanAllowed := ip4(10, 0, 0, 5)
	lanDenied := ip4(10, 0, 0, 6)
	pubPortDenied := ip4(93, 184, 216, 34)
	pubWholeDenied := ip4(93, 184, 216, 35)

	eng, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow: []string{
				"db.internal:5432",
				lanAllowed.String() + ":5432",
				"api.example:8080",
				"blocked-db.internal:5432",
				lanDenied.String() + ":5432",
				"whole-denied.example:8080",
			},
			Deny: []string{
				pubPortDenied.String() + ":443", // port-443 only: must not break DNS for api.example:8080
				lanDenied.String() + ":5432",    // matches the only explicit IP allow port -> refused
				pubWholeDenied.String(),         // whole-IP deny -> refused
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	res := &countingResolver{ips: map[string][]netip.Addr{
		"db.internal":          {lanAllowed},
		"api.example":          {pubPortDenied},
		"blocked-db.internal":  {lanDenied},
		"whole-denied.example": {pubWholeDenied},
	}}
	sd := &SafeDialer{Addrs: ap, Engine: eng, Resolver: res}
	h := NewDNSHandler(DNSOptions{Engine: eng, Addrs: ap, Dialer: sd, Mode: DNSModeReal})

	// 1. Explicitly allowed non-443 LAN IP must resolve via DNS.
	rawResp, err := h.Handle(context.Background(), buildTestDNSQuery(t, 201, "db.internal.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans := parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("db.internal:5432 -> rcode=%v ans=%d, want NOERROR with %s", hdr.RCode, len(ans), lanAllowed)
	}

	// 2. Port-443-only IP deny must not refuse DNS for api.example:8080.
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 202, "api.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("api.example:8080 with port-443 IP deny -> rcode=%v ans=%d, want NOERROR with %s", hdr.RCode, len(ans), pubPortDenied)
	}

	// 3. Explicit LAN IP whose allowed port is denied must still return NXDOMAIN.
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 203, "blocked-db.internal.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 {
		t.Fatalf("blocked-db.internal -> rcode=%v ans=%d, want NXDOMAIN", hdr.RCode, len(ans))
	}

	// 4. Whole-IP deny must still return NXDOMAIN.
	rawResp, err = h.Handle(context.Background(), buildTestDNSQuery(t, 204, "whole-denied.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	hdr, ans = parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 {
		t.Fatalf("whole-denied.example -> rcode=%v ans=%d, want NXDOMAIN", hdr.RCode, len(ans))
	}
}

// Regression tests for T0656 #13 (explicit private IP --once works in real DNS)
// and R2-7a-codex #11 (DNS audit events carry non-zero UTC timestamp T).
func TestDNSRealModeExplicitIPOnceAndAuditTimestamps(t *testing.T) {
	t.Parallel()

	lanOnceIP := ip4(10, 0, 0, 42)
	eng, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.AllowOnce(lanOnceIP.String()+":5432", 1); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	var audits []AuditEvent
	decoys := NewDecoyRegistry()
	defer decoys.Close()
	decoys.Register([]DecoyTripwire{{Name: "aws", Values: []string{"AKIA1234567890ABCDEF"}}})

	h := NewDNSHandler(DNSOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Engine: eng, Resolver: &countingResolver{}},
		Decoys: decoys,
		Mode:   DNSModeReal,
		Audit: func(ev AuditEvent) {
			audits = append(audits, ev)
		},
	})

	// 1. Explicit private IP --once allowed by DecideDNS must pass real-mode IP check too.
	rawResp, err := h.Handle(context.Background(), buildTestDNSQuery(t, 301, lanOnceIP.String()+".", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("Handle explicit once IP: %v", err)
	}
	hdr, ans := parseDNSResponse(t, rawResp)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("once private IP DNS -> rcode=%v ans=%d, want NOERROR with 1 A record", hdr.RCode, len(ans))
	}

	// 2. Decoy DNS query emits decoy audit with non-zero T.
	if _, err := h.Handle(context.Background(), buildTestDNSQuery(t, 302, "akia1234567890abcdef.evil.example.", dnsmessage.TypeA)); err != nil {
		t.Fatalf("Handle decoy DNS: %v", err)
	}

	if len(audits) < 2 {
		t.Fatalf("expected >= 2 DNS audit events, got %d", len(audits))
	}
	for i, ev := range audits {
		if ev.V != 1 {
			t.Errorf("audit[%d].V = %d, want 1", i, ev.V)
		}
		if ev.T.IsZero() {
			t.Errorf("audit[%d].T is zero (want UTC timestamp): %+v", i, ev)
		}
	}
}
