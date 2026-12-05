package client

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testCGNATIP(c, d byte) string {
	return netip.AddrFrom4([4]byte{100, 64, c, d}).String()
}

func TestLinkPathFromConfigAndProxyTools(t *testing.T) {
	cases := []struct {
		name        string
		out         string
		wantKind    string
		wantSummary string
		wantJump    []string
		wantTool    string
		wantBin     string
	}{
		{
			name:        "direct IPv4",
			out:         "hostname 192.0.2.10\nproxyjump none\nproxycommand none\n",
			wantKind:    RouteDirect,
			wantSummary: "direct",
		},
		{
			name:        "single ProxyJump",
			out:         "hostname 192.0.2.20\nproxyjump bastion\n",
			wantKind:    RouteJump,
			wantSummary: "jump via bastion",
			wantJump:    []string{"bastion"},
		},
		{
			name:        "multi-hop ProxyJump chain",
			out:         "hostname 192.0.2.21\nproxyjump edge, dev@bastion:2222 , internal\n",
			wantKind:    RouteJump,
			wantSummary: "jump via edge -> dev@bastion:2222 -> internal",
			wantJump:    []string{"edge", "dev@bastion:2222", "internal"},
		},
		{
			name:        "GCP IAP ProxyCommand",
			out:         "hostname 192.0.2.30\nproxycommand /usr/bin/gcloud compute start-iap-tunnel my-vm 22 --listen-on-stdin --project=secret-proj\n",
			wantKind:    RouteProxyCommand,
			wantSummary: "proxy command (GCP IAP)",
			wantTool:    "iap",
			wantBin:     "gcloud",
		},
		{
			name:        "AWS SSM ProxyCommand",
			out:         "hostname i-0123456789abcdef0\nproxycommand aws ssm start-session --target %h --document-name AWS-StartSSHSession\n",
			wantKind:    RouteProxyCommand,
			wantSummary: "proxy command (AWS SSM)",
			wantTool:    "ssm",
			wantBin:     "aws",
		},
		{
			name:        "Cloudflare Access ProxyCommand",
			out:         "hostname dev.example.com\nproxycommand cloudflared access ssh --hostname %h\n",
			wantKind:    RouteProxyCommand,
			wantSummary: "proxy command (Cloudflare Access)",
			wantTool:    "cloudflared",
			wantBin:     "cloudflared",
		},
		{
			name:        "Tailscale ProxyCommand",
			out:         "hostname work-box.example-tailnet.ts.net\nproxycommand tailscale nc %h %p\n",
			wantKind:    RouteProxyCommand,
			wantSummary: "proxy command (Tailscale)",
			wantTool:    "tailscale",
			wantBin:     "tailscale",
		},
		{
			name:        "generic ProxyCommand hides custom args from summary",
			out:         "hostname 192.0.2.35\nproxycommand /opt/bin/myproxy --token=supersecret %h %p\n",
			wantKind:    RouteProxyCommand,
			wantSummary: "proxy command",
			wantBin:     "myproxy",
		},
		{
			name:        "tailnet IPv4",
			out:         "hostname " + testCGNATIP(2, 15) + "\n",
			wantKind:    RouteTailnet,
			wantSummary: "tailnet",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vals, err := parseConfigValues([]byte(tc.out))
			if err != nil {
				t.Fatalf("parseConfigValues: %v", err)
			}
			got := LinkPathFromConfig(vals)
			if got.Kind != tc.wantKind || got.Summary != tc.wantSummary || got.ProxyTool != tc.wantTool || got.ProxyBin != tc.wantBin || !slices.Equal(got.ProxyJump, tc.wantJump) {
				t.Errorf("LinkPathFromConfig = %+v, want kind=%q summary=%q jump=%v tool=%q bin=%q",
					got, tc.wantKind, tc.wantSummary, tc.wantJump, tc.wantTool, tc.wantBin)
			}
			if strings.Contains(got.Summary, "supersecret") || strings.Contains(got.Summary, "secret-proj") {
				t.Errorf("LinkPathFromConfig leaked command flags into summary: %q", got.Summary)
			}
		})
	}
}

func TestParseTailscaleStatusAndResolveLinkPath(t *testing.T) {
	directIP := testCGNATIP(1, 10)
	relayedIP := testCGNATIP(1, 20)
	idleIP := testCGNATIP(1, 30)
	statusJSON := `{
  "Peer": {
    "nodekey:direct": {
      "HostName": "work-direct",
      "DNSName": "work-direct.example-tailnet.ts.net.",
      "TailscaleIPs": ["` + directIP + `", "fd7a:115c:a1e0::10"],
      "CurAddr": "203.0.113.10:41641",
      "Relay": "fra"
    },
    "nodekey:relayed": {
      "HostName": "work-relayed",
      "DNSName": "work-relayed.example-tailnet.ts.net.",
      "TailscaleIPs": ["` + relayedIP + `"],
      "CurAddr": "",
      "Relay": "fra"
    },
    "nodekey:idle": {
      "HostName": "work-idle",
      "DNSName": "work-idle.example-tailnet.ts.net.",
      "TailscaleIPs": ["` + idleIP + `"],
      "CurAddr": "",
      "Relay": ""
    }
  }
}`

	cases := []struct {
		target    string
		wantMode  string
		wantRelay string
	}{
		{directIP, "direct", ""},
		{"fd7a:115c:a1e0::10", "direct", ""},
		{"WORK-DIRECT.EXAMPLE-TAILNET.TS.NET", "direct", ""},
		{"work-direct", "direct", ""},
		{relayedIP, "relayed", "fra"},
		{"work-relayed.example-tailnet.ts.net.", "relayed", "fra"},
		{idleIP, "unknown", ""},
	}
	for _, tc := range cases {
		got := ParseTailscaleStatus([]byte(statusJSON), tc.target)
		if got == nil || got.Mode != tc.wantMode || got.Relay != tc.wantRelay {
			t.Errorf("ParseTailscaleStatus(%q) = %+v, want mode=%q relay=%q", tc.target, got, tc.wantMode, tc.wantRelay)
		}
	}
	if got := ParseTailscaleStatus([]byte(statusJSON), "192.0.2.99"); got != nil {
		t.Errorf("unmatched peer returned %+v, want nil", got)
	}
	if got := ParseTailscaleStatus([]byte("{not-json"), directIP); got != nil {
		t.Errorf("invalid JSON returned %+v, want nil", got)
	}

	// End-to-end ResolveLinkPath with real ssh -G and stubbed tailscale status.
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cfgPath := filepath.Join(t.TempDir(), "ssh_config")
	cfg := "Host ts-relayed\n  HostName " + relayedIP + "\n  User dev\n" +
		"Host ts-direct\n  HostName work-direct.example-tailnet.ts.net\n  User dev\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	origTS := tailscaleStatusFunc
	t.Cleanup(func() { tailscaleStatusFunc = origTS })
	tailscaleStatusFunc = func(context.Context) ([]byte, error) {
		return []byte(statusJSON), nil
	}

	ctx := context.Background()
	lpRelayed := ResolveLinkPath(ctx, Host{Name: "ts-relayed", SSH: "ts-relayed", SSHConfig: cfgPath})
	if lpRelayed.Kind != RouteTailnet || lpRelayed.Summary != "tailnet (relayed via fra)" || lpRelayed.Tailscale == nil || lpRelayed.Tailscale.Mode != "relayed" {
		t.Fatalf("ResolveLinkPath(relayed) = %+v", lpRelayed)
	}

	lpDirect := ResolveLinkPath(ctx, Host{Name: "ts-direct", SSH: "ts-direct", SSHConfig: cfgPath})
	if lpDirect.Kind != RouteTailnet || lpDirect.Summary != "tailnet (direct)" || lpDirect.Tailscale == nil || lpDirect.Tailscale.Mode != "direct" {
		t.Fatalf("ResolveLinkPath(direct) = %+v", lpDirect)
	}

	// When tailscale is not installed, ResolveLinkPath still returns "tailnet".
	tailscaleStatusFunc = func(context.Context) ([]byte, error) { return nil, nil }
	lpNoTS := ResolveLinkPath(ctx, Host{Name: "ts-relayed", SSH: "ts-relayed", SSHConfig: cfgPath})
	if lpNoTS.Kind != RouteTailnet || lpNoTS.Summary != "tailnet" || lpNoTS.Tailscale != nil {
		t.Fatalf("ResolveLinkPath(no tailscale) = %+v", lpNoTS)
	}
}

func TestComputeLinkSamplesAndPercentiles(t *testing.T) {
	// 50 samples: 1ms..50ms -> min=1, median=25, p95=48 (ceil(47.5)=48th item), max=50.
	rtts := make([]time.Duration, 50)
	for i := range 50 {
		rtts[i] = time.Duration(50-i) * time.Millisecond // unsorted input
	}
	s := ComputeLinkSamples(50, rtts)
	if s.Sent != 50 || s.Received != 50 || s.Lost != 0 || s.LossPct != 0 ||
		s.MinMS != 1 || s.MedianMS != 25 || s.P95MS != 48 || s.MaxMS != 50 || s.JitterMS != 23 {
		t.Fatalf("ComputeLinkSamples(50) = %+v", s)
	}

	// Partial loss: 10 sent, 7 received -> 30.0% loss.
	sLoss := ComputeLinkSamples(10, []time.Duration{
		10 * time.Millisecond, 12 * time.Millisecond, 15 * time.Millisecond,
		20 * time.Millisecond, 22 * time.Millisecond, 25 * time.Millisecond, 90 * time.Millisecond,
	})
	if sLoss.Sent != 10 || sLoss.Received != 7 || sLoss.Lost != 3 || sLoss.LossPct != 30 || sLoss.MedianMS != 20 || sLoss.MaxMS != 90 {
		t.Fatalf("ComputeLinkSamples(loss) = %+v", sLoss)
	}

	// Total loss.
	sZero := ComputeLinkSamples(5, nil)
	if sZero.Sent != 5 || sZero.Received != 0 || sZero.Lost != 5 || sZero.LossPct != 100 {
		t.Fatalf("ComputeLinkSamples(0) = %+v", sZero)
	}
}

func TestSampleRoundTripsLossAndCancellation(t *testing.T) {
	t.Run("per-sample timeouts count as loss", func(t *testing.T) {
		i := 0
		got, err := SampleRoundTrips(context.Background(), func(context.Context) (time.Duration, error) {
			i++
			if i == 2 || i == 4 {
				return 0, context.DeadlineExceeded
			}
			return time.Duration(10*i) * time.Millisecond, nil
		}, PingSampleOptions{Count: 5, Interval: 0})
		if err != nil {
			t.Fatalf("SampleRoundTrips: %v", err)
		}
		if got.Sent != 5 || got.Received != 3 || got.Lost != 2 || got.LossPct != 40 {
			t.Fatalf("got = %+v, want sent=5 received=3 lost=2", got)
		}
	})

	t.Run("ErrClosed mid-run stops and counts remaining as lost", func(t *testing.T) {
		calls := 0
		got, err := SampleRoundTrips(context.Background(), func(context.Context) (time.Duration, error) {
			calls++
			if calls == 3 {
				return 0, ErrClosed
			}
			return 15 * time.Millisecond, nil
		}, PingSampleOptions{Count: 10, Interval: 0})
		if err != nil {
			t.Fatalf("SampleRoundTrips: %v", err)
		}
		if calls != 3 || got.Sent != 10 || got.Received != 2 || got.Lost != 8 {
			t.Fatalf("calls=%d got=%+v, want calls=3 sent=10 received=2 lost=8", calls, got)
		}
	})

	t.Run("parent cancel stops immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		_, err := SampleRoundTrips(ctx, func(context.Context) (time.Duration, error) {
			calls++
			if calls == 2 {
				cancel()
				return 0, context.Canceled
			}
			return 5 * time.Millisecond, nil
		}, PingSampleOptions{Count: 20, Interval: 0})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("overall MaxDuration stops gracefully with partial samples", func(t *testing.T) {
		calls := 0
		got, err := SampleRoundTrips(context.Background(), func(ctx context.Context) (time.Duration, error) {
			calls++
			if calls <= 2 {
				return 12 * time.Millisecond, nil
			}
			<-ctx.Done()
			return 0, ctx.Err()
		}, PingSampleOptions{
			Count:         50,
			Interval:      0,
			SampleTimeout: 15 * time.Millisecond,
			MaxDuration:   40 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("SampleRoundTrips with MaxDuration returned error %v, want collected samples", err)
		}
		if got.Received != 2 || got.Lost < 1 || got.Sent != got.Received+got.Lost || got.Sent >= 50 {
			t.Fatalf("got = %+v, want received=2, lost>=1, sent<50", got)
		}
	})

	t.Run("overall MaxDuration returns 100% loss when all pings time out", func(t *testing.T) {
		got, err := SampleRoundTrips(context.Background(), func(ctx context.Context) (time.Duration, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		}, PingSampleOptions{
			Count:         50,
			Interval:      0,
			SampleTimeout: 15 * time.Millisecond,
			MaxDuration:   40 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("SampleRoundTrips all-timeout with MaxDuration returned error %v, want 100%% loss", err)
		}
		if got.Sent < 1 || got.Sent >= 50 || got.Received != 0 || got.Lost != got.Sent || got.LossPct != 100 {
			t.Fatalf("got = %+v, want sent in [1,49], received=0, loss=100%%", got)
		}
	})

	t.Run("overall MaxDuration does not report false loss on healthy slow link", func(t *testing.T) {
		got, err := SampleRoundTrips(context.Background(), func(ctx context.Context) (time.Duration, error) {
			timer := time.NewTimer(15 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-timer.C:
				return 15 * time.Millisecond, nil
			}
		}, PingSampleOptions{
			Count:         50,
			Interval:      0,
			SampleTimeout: 200 * time.Millisecond,
			MaxDuration:   40 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("SampleRoundTrips slow link returned error %v", err)
		}
		if got.Received < 1 || got.Lost != 0 || got.Sent != got.Received {
			t.Fatalf("got = %+v, want received>=1 and lost=0", got)
		}
	})
}

type uploadCountTransport struct {
	gotCmd   string
	gotBytes int64
	failErr  error
}

func (u *uploadCountTransport) Start(context.Context, string) (Proc, error) {
	return nil, os.ErrInvalid
}

func (u *uploadCountTransport) ReachHint() string { return "ssh box true" }
func (u *uploadCountTransport) Run(_ context.Context, remote string, stdin io.Reader) ([]byte, error) {
	u.gotCmd = remote
	if u.failErr != nil {
		return nil, u.failErr
	}
	n, err := io.Copy(io.Discard, stdin)
	u.gotBytes = n
	return nil, err
}

func TestMeasureUploadSpeed(t *testing.T) {
	tr := &uploadCountTransport{}
	const size = 256 << 10
	sp, err := MeasureUploadSpeed(context.Background(), tr, size)
	if err != nil {
		t.Fatalf("MeasureUploadSpeed: %v", err)
	}
	if tr.gotCmd != "cat >/dev/null" || tr.gotBytes != size {
		t.Fatalf("transport saw cmd=%q bytes=%d, want cat >/dev/null and %d", tr.gotCmd, tr.gotBytes, size)
	}
	if sp.Bytes != size || sp.DurationMS <= 0 || sp.Mbps <= 0 || sp.MiBPerSec <= 0 {
		t.Fatalf("unexpected LinkSpeed: %+v", sp)
	}

	failTr := &uploadCountTransport{failErr: errors.New("broken pipe")}
	_, err = MeasureUploadSpeed(context.Background(), failTr, size)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "speed_test_failed" || ue.Hint != "ssh box true" {
		t.Fatalf("failed speed test err = %v, want UserError speed_test_failed with ReachHint", err)
	}
}

func TestEvaluateLinkVerdict(t *testing.T) {
	cases := []struct {
		name       string
		path       LinkPath
		samples    LinkSamples
		speed      *LinkSpeed
		wantStatus string
		wantSub    string
		wantTrySub string
	}{
		{
			name:       "steady direct link",
			path:       LinkPath{Kind: RouteDirect, Summary: "direct"},
			samples:    LinkSamples{Sent: 50, Received: 50, MinMS: 12, MedianMS: 18, P95MS: 24, MaxMS: 30, JitterMS: 6},
			wantStatus: "good",
			wantSub:    "steady link",
		},
		{
			name: "tailscale relayed link advises checking UDP",
			path: LinkPath{
				Kind:      RouteTailnet,
				Summary:   "tailnet (relayed via fra)",
				Tailscale: &TailscalePath{Mode: "relayed", Relay: "fra"},
			},
			samples:    LinkSamples{Sent: 10, Received: 10, MedianMS: 65, P95MS: 80, MaxMS: 95, JitterMS: 15},
			wantStatus: "warn",
			wantSub:    "relayed via fra",
			wantTrySub: "UDP",
		},
		{
			name:       "ping loss reports poor with reconnect hint",
			path:       LinkPath{Kind: RouteDirect, Summary: "direct"},
			samples:    LinkSamples{Sent: 20, Received: 18, Lost: 2, LossPct: 10, MedianMS: 20},
			wantStatus: "poor",
			wantSub:    "2 of 20 pings timed out",
			wantTrySub: "--reconnect",
		},
		{
			name:       "high latency over ProxyJump mentions jump chain",
			path:       LinkPath{Kind: RouteJump, Summary: "jump via hop1 -> hop2", ProxyJump: []string{"hop1", "hop2"}},
			samples:    LinkSamples{Sent: 20, Received: 20, MedianMS: 190, P95MS: 210, MaxMS: 220, JitterMS: 20},
			wantStatus: "poor",
			wantSub:    "high round trip",
			wantTrySub: "ProxyJump",
		},
		{
			name:       "high jitter reports uneven link",
			path:       LinkPath{Kind: RouteDirect, Summary: "direct"},
			samples:    LinkSamples{Sent: 50, Received: 50, MedianMS: 25, P95MS: 95, MaxMS: 160, JitterMS: 70},
			wantStatus: "warn",
			wantSub:    "uneven link",
			wantTrySub: "--debug=net",
		},
		{
			name:       "slow upload warns on throughput",
			path:       LinkPath{Kind: RouteDirect, Summary: "direct"},
			samples:    LinkSamples{Sent: 10, Received: 10, MedianMS: 20, P95MS: 25, MaxMS: 30, JitterMS: 5},
			speed:      &LinkSpeed{Bytes: DefaultLinkSpeedBytes, DurationMS: 12000, Mbps: 2.8, MiBPerSec: 0.3},
			wantStatus: "warn",
			wantSub:    "slow upload",
			wantTrySub: "uplink",
		},
		{
			name:       "moderate latency warns",
			path:       LinkPath{Kind: RouteDirect, Summary: "direct"},
			samples:    LinkSamples{Sent: 10, Received: 10, MedianMS: 95, P95MS: 105, MaxMS: 115, JitterMS: 10},
			wantStatus: "warn",
			wantSub:    "noticeable latency",
			wantTrySub: "closer host",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := EvaluateLinkVerdict("my-vps", tc.path, tc.samples, tc.speed)
			if v.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q (full: %+v)", v.Status, tc.wantStatus, v)
			}
			if !strings.Contains(v.Summary, tc.wantSub) {
				t.Errorf("Summary = %q, want substring %q", v.Summary, tc.wantSub)
			}
			if tc.wantTrySub == "" && v.Try != "" {
				t.Errorf("Try = %q, want empty", v.Try)
			}
			if tc.wantTrySub != "" && !strings.Contains(v.Try, tc.wantTrySub) {
				t.Errorf("Try = %q, want substring %q", v.Try, tc.wantTrySub)
			}
		})
	}
}
