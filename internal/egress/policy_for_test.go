package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestOnceAndForLiveGrants(t *testing.T) {
	cfg, err := ParsePolicy([]byte(`
session = "box/s"
[sandbox]
preset = "locked"
[lock]
network.deny = ["locked.example.com"]
`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 50 concurrent flows racing on a single --once grant: exactly 1 must pass.
	if err := eng.AllowOnce("once.example.com", 1); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}
	const racers = 50
	var allowed atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			dec := eng.DecideForFlow(Request{Host: "once.example.com", Port: 443})
			if dec.Action == ActionAllow {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := allowed.Load(); got != 1 {
		t.Fatalf("concurrent --once flows allowed = %d, want exactly 1", got)
	}
	if dec := eng.DecideForFlow(Request{Host: "once.example.com", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("second flow after --once = %+v, want deny", dec)
	}

	// --for grant expires cleanly at its exact deadline.
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	eng.nowFunc = func() time.Time { return now }
	deadline := now.Add(30 * time.Minute)
	if err := eng.AllowFor("timed.example.com", deadline); err != nil {
		t.Fatalf("AllowFor: %v", err)
	}
	if err := eng.AllowFor("timed.example.com:80", deadline); err != nil {
		t.Fatalf("AllowFor port 80: %v", err)
	}
	if err := eng.AllowFor("POST registry.npmjs.org/*", deadline); err != nil {
		t.Fatalf("AllowFor scoped: %v", err)
	}
	if dec := eng.Decide(Request{Host: "timed.example.com", Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("before expiry Decide = %+v, want allow", dec)
	}
	if dec := eng.DecideHTTP(Request{Host: "timed.example.com", Port: 80, Method: "GET", Path: "/ok"}); dec.Action != ActionAllow {
		t.Fatalf("before expiry DecideHTTP host = %+v, want allow", dec)
	}
	if dec := eng.DecideHTTP(Request{Host: "registry.npmjs.org", Port: 443, Method: "POST", Path: "/pkg"}); dec.Action != ActionAllow {
		t.Fatalf("before expiry DecideHTTP scoped = %+v, want allow", dec)
	}
	if sdec := eng.CheckServiceRequest("registry.npmjs.org", 443, "POST", "/pkg", nil); !sdec.Allowed {
		t.Fatalf("before expiry CheckServiceRequest = %+v, want allowed", sdec)
	}
	if dec := eng.DecideDNS("timed.example.com"); dec.Action != ActionAllow {
		t.Fatalf("before expiry DecideDNS = %+v, want allow", dec)
	}
	foundTimed := false
	for _, r := range eng.SnapshotRules() {
		if r.Target == "timed.example.com" && r.ExpiresAt != nil && r.ExpiresAt.Equal(deadline) {
			foundTimed = true
		}
	}
	if !foundTimed {
		t.Fatalf("SnapshotRules missing active timed grant with ExpiresAt")
	}

	// At deadline: denied in Decide, DecideHTTP, CheckServiceRequest, DecideDNS, and omitted from SnapshotRules.
	now = deadline
	if dec := eng.Decide(Request{Host: "timed.example.com", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("at expiry Decide = %+v, want deny", dec)
	}
	if dec := eng.DecideHTTP(Request{Host: "timed.example.com", Port: 80, Method: "GET", Path: "/ok"}); dec.Action != ActionDeny {
		t.Fatalf("at expiry DecideHTTP host = %+v, want deny", dec)
	}
	if dec := eng.DecideHTTP(Request{Host: "registry.npmjs.org", Port: 443, Method: "POST", Path: "/pkg"}); dec.Action != ActionDeny {
		t.Fatalf("at expiry DecideHTTP scoped = %+v, want deny", dec)
	}
	if sdec := eng.CheckServiceRequest("registry.npmjs.org", 443, "POST", "/pkg", nil); sdec.Allowed {
		t.Fatalf("at expiry CheckServiceRequest = %+v, want denied", sdec)
	}
	if dec := eng.DecideDNS("timed.example.com"); dec.Action != ActionDeny {
		t.Fatalf("at expiry DecideDNS = %+v, want deny", dec)
	}
	for _, r := range eng.SnapshotRules() {
		if r.Target == "timed.example.com" {
			t.Fatalf("expired timed grant still present in SnapshotRules: %+v", r)
		}
	}

	// Locked deny refuses AllowFor as well.
	if err := eng.AllowFor("locked.example.com", now.Add(time.Hour)); !errors.Is(err, ErrPolicyLocked) {
		t.Fatalf("AllowFor(locked) = %v, want ErrPolicyLocked", err)
	}
}

func TestDecideDNSAllowsOnceWithoutConsuming(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "box/dns-once",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Unknown: UnknownDeny,
			Deny:    []string{"denied.example.com:8443"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if dec := eng.DecideDNS("once-dns.example.com"); dec.Action != ActionDeny {
		t.Fatalf("before AllowOnce DecideDNS = %+v, want deny", dec)
	}
	if err := eng.AllowOnce("once-dns.example.com", 1); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}
	// Repeated DNS lookups must allow without consuming the single --once grant.
	for i := range 2 {
		if dec := eng.DecideDNS("once-dns.example.com"); dec.Action != ActionAllow || dec.Rule != "once:once-dns.example.com" {
			t.Fatalf("DecideDNS lookup %d = %+v, want allow once:once-dns.example.com", i, dec)
		}
	}
	// The actual flow still consumes the single use.
	if dec := eng.DecideForFlow(Request{Host: "once-dns.example.com", Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("DecideForFlow after DecideDNS = %+v, want allow", dec)
	}
	if dec := eng.DecideDNS("once-dns.example.com"); dec.Action != ActionDeny {
		t.Fatalf("DecideDNS after flow consumption = %+v, want deny", dec)
	}

	// Port-specific deny still beats a --once grant on that same port.
	if err := eng.AllowOnce("denied.example.com:8443", 1); err != nil {
		t.Fatalf("AllowOnce denied port: %v", err)
	}
	if dec := eng.DecideDNS("denied.example.com"); dec.Action != ActionDeny {
		t.Fatalf("DecideDNS on denied host:port = %+v, want deny", dec)
	}
}

func TestGrantPresetAndEgressTOMLParity(t *testing.T) {
	if got, want := grant.PresetHosts("balanced"), PresetHosts(PresetBalanced); !slices.Equal(got, want) {
		t.Fatalf("grant.PresetHosts(balanced) = %v, want %v", got, want)
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	pol, err := grant.Merge([]api.Layer{
		{Kind: api.LayerAll, Network: &api.LayerNetwork{Deny: []string{"evil.example.com"}}},
		{Kind: api.LayerSession, Network: &api.LayerNetwork{Allow: []string{"evil.example.com", "good.example.com"}}},
	}, grant.MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	cfg, err := ParsePolicy([]byte(grant.BuildEgressTOML(pol, "s1", "")))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if d := eng.Decide(Request{Host: "evil.example.com", Port: 443}); d.Action != ActionDeny {
		t.Errorf("egress Decide(evil) = %+v, want deny", d)
	}
	if d := eng.Decide(Request{Host: "good.example.com", Port: 443}); d.Action != ActionAllow {
		t.Errorf("egress Decide(good) = %+v, want allow", d)
	}
}

func TestTimedGrantExpiryEvictsOpenSpliceTunnelAndPrunesGrant(t *testing.T) {
	t.Parallel()
	eng, err := NewEngine(Config{
		Session: "s/timed-evict",
		Sandbox: SandboxConfig{Preset: PresetLocked},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	upServer, upClient := net.Pipe()
	defer func() { _ = upServer.Close() }()
	go func() {
		defer func() { _ = upServer.Close() }()
		_, _ = io.Copy(upServer, upServer)
	}()

	dialer := NewSafeDialer(nil, eng)
	dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
		return upClient, nil
	}
	srv, err := NewServer(ServerOptions{Engine: eng, Dialer: dialer})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	if err := eng.AllowFor("timed.example:8443", time.Now().Add(40*time.Millisecond)); err != nil {
		t.Fatalf("AllowFor: %v", err)
	}
	dec := eng.Decide(Request{Host: "timed.example", Port: 8443})
	if dec.Action != ActionAllow {
		t.Fatalf("Decide before expiry = %+v, want allow", dec)
	}

	clientSide, serverSide := net.Pipe()
	defer func() { _ = clientSide.Close() }()
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		defer func() { _ = serverSide.Close() }()
		srv.runSpliceTunnel(context.Background(), serverSide, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "timed.example", 8443, http.MethodConnect, dec, nil, false)
	}()

	// Verify tunnel works before expiry.
	if _, err := io.WriteString(clientSide, "ping"); err != nil {
		t.Fatalf("write before expiry: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(clientSide, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo before expiry = (%q, %v), want ping", buf, err)
	}

	// Expiry watcher must prune the grant and evict the established tunnel automatically.
	select {
	case <-tunnelDone:
	case <-time.After(2 * time.Second):
		t.Fatal("open splice tunnel was not evicted after timed grant expired")
	}
	if _, has := eng.NextGrantExpiry(); has {
		t.Fatal("expired timed grant was not pruned from Engine")
	}
	if after := eng.Decide(Request{Host: "timed.example", Port: 8443}); after.Action != ActionDeny {
		t.Fatalf("Decide after expiry = %+v, want deny", after)
	}
	// Adding a far-future timed grant and closing the server must join cleanly without blocking.
	if err := eng.AllowFor("later.example:8443", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("AllowFor future: %v", err)
	}
	srv.Close()
}
