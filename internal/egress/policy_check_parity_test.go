package egress

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func boolPtr(v bool) *bool { return &v }

// TestEgressAndPolicyCheckParity runs every policy and refused-range scenario
// through both the real egress Engine (plus AddressPolicy) and grant.Decide
// (used by `policy check`) and asserts they produce the same decision, rule
// and reason (decision 0064: one source of truth).
func TestEgressAndPolicyCheckParity(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	hostLAN := ip4(10, 128, 0, 5)
	lanPeer := ip4(10, 128, 0, 1)
	hostPub := ip4(203, 0, 113, 42)
	loopV4 := ip4(127, 0, 0, 1)
	loopV6 := netip.MustParseAddr("::1")
	hostAddrs, err := NewAddressPolicyWithHosts([]netip.Addr{hostLAN, hostPub, loopV4, loopV6})
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct {
		name           string
		preset         string
		lan            *bool
		unknown        string
		agent          string
		locks          []string
		denies         []string
		allows         []string
		pushes         []string
		target         string
		reqHost        string
		reqPort        int
		wantAction     string
		wantEgressRule string
		wantCheckRule  string
		wantLayer      string
		wantReasonSub  string
		hostOnlyDiff   bool // host's own non-loopback IP: refused on host, allowed with note offline
	}

	cases := []testCase{
		{
			name:           "ipv4 cloud metadata under default open",
			preset:         "open",
			target:         "169.254.169.254",
			reqHost:        "169.254.169.254",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv4 link-local and cloud metadata (RFC 3927)",
		},
		{
			name:           "ipv4 cloud metadata under balanced unknown=ask never opens hold",
			preset:         "balanced",
			unknown:        "ask",
			target:         "169.254.169.254:80",
			reqHost:        "169.254.169.254",
			reqPort:        80,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv4 link-local and cloud metadata (RFC 3927)",
		},
		{
			name:           "ipv4 cloud metadata under locked unknown=deny",
			preset:         "locked",
			unknown:        "deny",
			target:         "169.254.169.254",
			reqHost:        "169.254.169.254",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv4 link-local and cloud metadata (RFC 3927)",
		},
		{
			name:           "ipv6 cloud metadata inside fc00::/7 under open+lan",
			preset:         "open",
			lan:            boolPtr(true),
			target:         "fd00:ec2::254",
			reqHost:        "fd00:ec2::254",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "cloud IPv6 metadata address",
		},
		{
			name:           "ipv4 loopback matches offline and host lo identically",
			preset:         "open",
			target:         "127.0.0.1",
			reqHost:        "127.0.0.1",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv4 loopback (RFC 1122)",
		},
		{
			name:           "ipv6 loopback matches offline and host lo identically",
			preset:         "open",
			target:         "::1",
			reqHost:        "::1",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv6 loopback (RFC 4291)",
		},
		{
			name:           "ipv6 link-local",
			preset:         "open",
			target:         "fe80::1",
			reqHost:        "fe80::1",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv6 link-local address (RFC 4291)",
		},
		{
			name:           "unspecified ipv4",
			preset:         "open",
			target:         "0.0.0.0",
			reqHost:        "0.0.0.0",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "unspecified IPv4 network (RFC 1122)",
		},
		{
			name:           "synthetic dns benchmarking range",
			preset:         "open",
			target:         "198.18.0.1",
			reqHost:        "198.18.0.1",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "benchmarking and synthetic DNS range (RFC 2544)",
		},
		{
			name:           "ipv4 multicast",
			preset:         "open",
			target:         "224.0.0.1",
			reqHost:        "224.0.0.1",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv4 multicast (RFC 5771)",
		},
		{
			name:           "ipv4 broadcast",
			preset:         "open",
			target:         "255.255.255.255",
			reqHost:        "255.255.255.255",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "reserved and broadcast IPv4 range (RFC 1112)",
		},
		{
			name:           "ipv4-mapped ipv6 cloud metadata",
			preset:         "open",
			target:         "::ffff:169.254.169.254",
			reqHost:        "::ffff:169.254.169.254",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "IPv4 link-local and cloud metadata (RFC 3927)",
		},
		{
			name:           "nat64 embedding cloud metadata",
			preset:         "open",
			target:         "64:ff9b::169.254.169.254",
			reqHost:        "64:ff9b::169.254.169.254",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "NAT64 embeds refused address 169.254.169.254",
		},
		{
			name:           "6to4 transition prefix",
			preset:         "open",
			target:         "2002:a9fe:a9fe::1",
			reqHost:        "2002:a9fe:a9fe::1",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "6to4",
		},
		{
			name:           "host own LAN interface address",
			preset:         "open",
			lan:            boolPtr(true),
			target:         hostLAN.String(),
			reqHost:        hostLAN.String(),
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "host's own address",
			hostOnlyDiff:   true,
		},
		{
			name:           "host own public interface address beats explicit allow",
			preset:         "balanced",
			allows:         []string{hostPub.String()},
			target:         hostPub.String(),
			reqHost:        hostPub.String(),
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "host's own address",
			hostOnlyDiff:   true,
		},
		{
			name:           "lan peer allowed under open+lan=true",
			preset:         "open",
			lan:            boolPtr(true),
			target:         lanPeer.String(),
			reqHost:        lanPeer.String(),
			reqPort:        443,
			wantAction:     "allow",
			wantEgressRule: "preset:open",
			wantCheckRule:  "preset:open",
		},
		{
			name:           "lan peer refused under open+lan=false",
			preset:         "open",
			lan:            boolPtr(false),
			target:         lanPeer.String(),
			reqHost:        lanPeer.String(),
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "private IPv4 network (RFC 1918)",
		},
		{
			name:           "lan peer refused under balanced+unknown=allow",
			preset:         "balanced",
			unknown:        "allow",
			target:         lanPeer.String(),
			reqHost:        lanPeer.String(),
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "range",
			wantCheckRule:  "range",
			wantLayer:      "built-in",
			wantReasonSub:  "private IPv4 network (RFC 1918)",
		},
		{
			name:           "lan peer allowed by explicit IP rule under balanced",
			preset:         "balanced",
			allows:         []string{lanPeer.String() + ":5432"},
			target:         lanPeer.String() + ":5432",
			reqHost:        lanPeer.String(),
			reqPort:        5432,
			wantAction:     "allow",
			wantEgressRule: "allow:" + lanPeer.String() + ":5432",
			wantCheckRule:  lanPeer.String() + ":5432",
		},
		{
			name:           "direct model API api.anthropic.com refused under open+claude",
			preset:         "open",
			agent:          "claude",
			target:         "api.anthropic.com",
			reqHost:        "api.anthropic.com",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "gateway:api.anthropic.com",
			wantCheckRule:  "gateway:api.anthropic.com",
			wantLayer:      "built-in",
			wantReasonSub:  "model gateway route",
		},
		{
			name:           "direct model API api.openai.com refused under open+codex",
			preset:         "open",
			agent:          "codex",
			target:         "api.openai.com",
			reqHost:        "api.openai.com",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "gateway:api.openai.com",
			wantCheckRule:  "gateway:api.openai.com",
			wantLayer:      "built-in",
			wantReasonSub:  "model gateway route",
		},
		{
			name:           "direct model API chatgpt.com refused under open+codex",
			preset:         "open",
			agent:          "codex",
			target:         "chatgpt.com",
			reqHost:        "chatgpt.com",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "gateway:chatgpt.com",
			wantCheckRule:  "gateway:chatgpt.com",
			wantLayer:      "built-in",
			wantReasonSub:  "model gateway route",
		},
		{
			name:           "agent non-gateway host allowed under locked",
			preset:         "locked",
			agent:          "claude",
			target:         "platform.claude.com",
			reqHost:        "platform.claude.com",
			reqPort:        443,
			wantAction:     "allow",
			wantEgressRule: "agent:claude",
			wantCheckRule:  "platform.claude.com",
			wantLayer:      "built-in:agent:claude",
		},
		{
			name:           "lock wins over preset open",
			preset:         "open",
			locks:          []string{"evil.example.com"},
			target:         "evil.example.com",
			reqHost:        "evil.example.com",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "lock:evil.example.com",
			wantCheckRule:  "evil.example.com",
			wantLayer:      "lock:all",
		},
		{
			name:           "explicit deny beats explicit allow",
			preset:         "balanced",
			allows:         []string{"contested.example.com"},
			denies:         []string{"contested.example.com"},
			target:         "contested.example.com",
			reqHost:        "contested.example.com",
			reqPort:        443,
			wantAction:     "deny",
			wantEgressRule: "deny:contested.example.com",
			wantCheckRule:  "contested.example.com",
		},
		{
			name:           "explicit allow on 443",
			preset:         "locked",
			allows:         []string{"api.stripe.com"},
			target:         "api.stripe.com",
			reqHost:        "api.stripe.com",
			reqPort:        443,
			wantAction:     "allow",
			wantEgressRule: "allow:api.stripe.com",
			wantCheckRule:  "api.stripe.com",
		},
		{
			name:           "explicit allow defaults to 443 and refuses port 80",
			preset:         "locked",
			allows:         []string{"api.stripe.com"},
			target:         "api.stripe.com:80",
			reqHost:        "api.stripe.com",
			reqPort:        80,
			wantAction:     "deny",
			wantEgressRule: "unknown:deny",
			wantCheckRule:  "unknown:deny",
		},
		{
			name:           "balanced preset allows pypi.org on 443",
			preset:         "balanced",
			target:         "pypi.org",
			reqHost:        "pypi.org",
			reqPort:        443,
			wantAction:     "allow",
			wantEgressRule: "preset:balanced",
			wantCheckRule:  "pypi.org",
		},
		{
			name:           "push grant allows host on 443",
			preset:         "locked",
			pushes:         []string{"git.corp.example/acme/api"},
			target:         "git.corp.example",
			reqHost:        "git.corp.example",
			reqPort:        443,
			wantAction:     "allow",
			wantEgressRule: "push:git.corp.example/acme/api",
			wantCheckRule:  "push:git.corp.example/acme/api",
		},
		{
			name:           "unknown=ask under balanced",
			preset:         "balanced",
			unknown:        "ask",
			target:         "unknown.example.org",
			reqHost:        "unknown.example.org",
			reqPort:        443,
			wantAction:     "ask",
			wantEgressRule: "unknown:ask",
			wantCheckRule:  "unknown:ask",
		},
		{
			name:           "unknown=allow under locked",
			preset:         "locked",
			unknown:        "allow",
			target:         "unknown.example.org",
			reqHost:        "unknown.example.org",
			reqPort:        443,
			wantAction:     "allow",
			wantEgressRule: "unknown:allow",
			wantCheckRule:  "unknown:allow",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			layers := []api.Layer{{
				Kind:    api.LayerAll,
				Sandbox: &api.LayerSandbox{Preset: tc.preset},
				Network: &api.LayerNetwork{
					LAN:     tc.lan,
					Unknown: tc.unknown,
					Allow:   tc.allows,
					Deny:    tc.denies,
					Push:    tc.pushes,
				},
			}}
			if len(tc.locks) > 0 {
				layers[0].Lock = &api.Lock{Network: &api.LayerNetwork{Deny: tc.locks}}
			}
			pol, err := grant.Merge(layers, grant.MergeOptions{Now: now})
			if err != nil {
				t.Fatalf("grant.Merge: %v", err)
			}
			cfg, err := ParsePolicy([]byte(grant.BuildEgressTOML(pol, "host/sess", tc.agent)))
			if err != nil {
				t.Fatalf("ParsePolicy: %v", err)
			}
			eng, err := NewEngine(cfg)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			eng.nowFunc = func() time.Time { return now }
			eng.SetAddressPolicy(hostAddrs)

			// 1. Real egress Engine.Decide + CheckTarget (with host interface addresses).
			egDec := eng.Decide(Request{Host: tc.reqHost, Port: tc.reqPort})
			egAction := string(egDec.Action)
			if egDec.Rule == "unknown:ask" {
				egAction = "ask"
			}
			if egAction != tc.wantAction || egDec.Rule != tc.wantEgressRule {
				t.Fatalf("Engine.Decide = {action=%q rule=%q why=%q}, want {action=%q rule=%q}",
					egAction, egDec.Rule, egDec.Why, tc.wantAction, tc.wantEgressRule)
			}
			if tc.wantReasonSub != "" && !strings.Contains(egDec.Why, tc.wantReasonSub) {
				t.Errorf("Engine.Decide why = %q, want substring %q", egDec.Why, tc.wantReasonSub)
			}

			liveCheck := eng.CheckTarget("net", tc.target, tc.agent, hostAddrs, false)
			if liveCheck.Action != tc.wantAction || liveCheck.Rule != tc.wantCheckRule {
				t.Fatalf("Engine.CheckTarget = %+v, want action=%q rule=%q", liveCheck, tc.wantAction, tc.wantCheckRule)
			}
			if tc.wantReasonSub != "" && !strings.Contains(liveCheck.Reason, tc.wantReasonSub) {
				t.Errorf("Engine.CheckTarget reason = %q, want substring %q", liveCheck.Reason, tc.wantReasonSub)
			}
			if liveCheck.Note != "" {
				t.Errorf("live Engine.CheckTarget unexpectedly set offline note: %q", liveCheck.Note)
			}

			// 2. Host-side grant.DecideWithOptions (same host AddressPolicy).
			hostDec := grant.DecideWithOptions(pol, "net", tc.target, tc.agent, grant.DecideOptions{Now: now, Addrs: hostAddrs})
			if hostDec.Action != liveCheck.Action || hostDec.Rule != liveCheck.Rule || hostDec.Reason != liveCheck.Reason {
				t.Fatalf("grant.DecideWithOptions vs Engine.CheckTarget mismatch:\n  grant:  %+v\n  egress: %+v", hostDec, liveCheck)
			}
			if tc.wantLayer != "" && hostDec.Layer != tc.wantLayer {
				t.Errorf("hostDec.Layer = %q, want %q", hostDec.Layer, tc.wantLayer)
			}

			// 3. Offline grant.Decide (laptop without host interfaces).
			offDec := grant.Decide(pol, "net", tc.target, tc.agent, now)
			if tc.hostOnlyDiff {
				if offDec.Action != "allow" || !strings.Contains(offDec.Note, "--in <host>/<session>") {
					t.Fatalf("offline check for host-own IP = %+v, want allow with --in <host>/<session> note", offDec)
				}
			} else {
				if offDec.Action != liveCheck.Action || offDec.Rule != liveCheck.Rule || offDec.Reason != liveCheck.Reason {
					t.Fatalf("offline grant.Decide vs egress mismatch:\n  offline: %+v\n  egress:  %+v", offDec, liveCheck)
				}
				if tc.wantLayer != "" && offDec.Layer != tc.wantLayer {
					t.Errorf("offDec.Layer = %q, want %q", offDec.Layer, tc.wantLayer)
				}
			}
		})
	}
}

// TestPolicyCheckCtlRPCAndSnapshotGatewayRules verifies that policy.check over
// the egress ctl stream checks live host interfaces, live grants and --once
// rules (without consuming them), and that SnapshotRules marks gateway-only
// model hosts as built-in:gateway denies rather than agent allows.
func TestPolicyCheckCtlRPCAndSnapshotGatewayRules(t *testing.T) {
	hostIP := ip4(10, 77, 0, 9)
	ap, err := NewAddressPolicyWithHosts([]netip.Addr{hostIP})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	supConn, egConn := net.Pipe()
	egDone := make(chan error, 1)
	go func() {
		egDone <- RunOnConn(ctx, "check-rpc", egConn, &ServerOptions{Addrs: ap})
	}()
	cli, err := NewClient(ctx, supConn, StartArgs{
		Session:    "box/check-rpc",
		Agent:      "claude",
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nunknown = \"deny\"\n",
	}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() {
		cancel()
		_ = cli.Close()
		<-egDone
	}()

	// Host interface IP refused with rule=range and reason "host's own address".
	decHost, err := cli.PolicyCheck(ctx, api.PolicyCheckArgs{Door: "net", Target: hostIP.String()})
	if err != nil {
		t.Fatalf("PolicyCheck(hostIP): %v", err)
	}
	if decHost.Action != "deny" || decHost.Rule != "range" || decHost.Layer != "built-in" || decHost.Reason != "host's own address" {
		t.Fatalf("PolicyCheck(hostIP) = %+v, want deny range built-in host's own address", decHost)
	}

	// Metadata IP refused with RFC 3927 reason.
	decIMDS, err := cli.PolicyCheck(ctx, api.PolicyCheckArgs{Door: "net", Target: "169.254.169.254"})
	if err != nil {
		t.Fatalf("PolicyCheck(IMDS): %v", err)
	}
	if decIMDS.Action != "deny" || decIMDS.Rule != "range" || decIMDS.Layer != "built-in" || !strings.Contains(decIMDS.Reason, "RFC 3927") {
		t.Fatalf("PolicyCheck(IMDS) = %+v, want deny range built-in RFC 3927", decIMDS)
	}

	// Gateway-only model host refused with gateway:api.anthropic.com.
	decGW, err := cli.PolicyCheck(ctx, api.PolicyCheckArgs{Door: "net", Target: "api.anthropic.com"})
	if err != nil {
		t.Fatalf("PolicyCheck(api.anthropic.com): %v", err)
	}
	if decGW.Action != "deny" || decGW.Rule != "gateway:api.anthropic.com" || decGW.Layer != "built-in" {
		t.Fatalf("PolicyCheck(api.anthropic.com) = %+v, want deny gateway:api.anthropic.com built-in", decGW)
	}

	// --once rule is visible to policy.check and NOT consumed by checking twice.
	if _, err := cli.AllowWithSnapshot(ctx, "once-check.example.com", true, 1); err != nil {
		t.Fatalf("AllowWithSnapshot(--once): %v", err)
	}
	for i := range 2 {
		decOnce, err := cli.PolicyCheck(ctx, api.PolicyCheckArgs{Door: "net", Target: "once-check.example.com"})
		if err != nil {
			t.Fatalf("PolicyCheck(once #%d): %v", i, err)
		}
		if decOnce.Action != "allow" || decOnce.Rule != "once-check.example.com" {
			t.Fatalf("PolicyCheck(once #%d) = %+v, want allow once-check.example.com", i, decOnce)
		}
	}

	// SnapshotRules must never list api.anthropic.com as an allow under agent:claude.
	snap, err := cli.PolicySnapshot(ctx)
	if err != nil {
		t.Fatalf("PolicySnapshot: %v", err)
	}
	foundGatewayDeny := false
	for _, r := range snap.Rules {
		if r.Target == "api.anthropic.com" {
			if r.Action == "allow" {
				t.Errorf("SnapshotRules listed gateway-only api.anthropic.com as allow: %+v", r)
			}
			if r.Action == "deny" && r.Layer == "built-in:gateway" {
				foundGatewayDeny = true
			}
		}
	}
	if !foundGatewayDeny {
		t.Errorf("SnapshotRules missing built-in:gateway deny for api.anthropic.com: %+v", snap.Rules)
	}
}
