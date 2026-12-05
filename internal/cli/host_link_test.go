package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestHostTestSamplesSpeedAndJSON(t *testing.T) {
	newTestHost(t)

	origInterval := hostPingInterval
	origSize := hostLinkSpeedBytes
	hostPingInterval = 0
	hostLinkSpeedBytes = 64 << 10
	t.Cleanup(func() {
		hostPingInterval = origInterval
		hostLinkSpeedBytes = origSize
	})

	// Multi-sample ping + upload speed text output.
	out := ok(t, "host", "test", "box", "--samples", "5", "--speed")
	for _, want := range []string{
		"box answers: connect ",
		"Samples (5 pings): median ",
		", p95 ",
		", max ",
		", loss 0%",
		"Upload: 0.1 MiB in ",
		"Verdict: ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("host test --samples 5 --speed missing %q:\n%s", want, out)
		}
	}

	// JSON output obeys v1 host_test schema (snake_case, no null, v:1) and includes additive fields.
	raw := okJSON(t, "host", "test", "box", "--samples", "5", "--speed", "--json")
	checkJSON(t, "host test --samples 5 --speed --json", raw, false)
	if err := schema.ValidateCLIOutput("host_test", []byte(raw)); err != nil {
		t.Fatalf("schema.ValidateCLIOutput(host_test) failed: %v\n%s", err, raw)
	}

	var rep schema.HostTestResult
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("unmarshal host test JSON: %v\n%s", err, raw)
	}
	if rep.V != schema.Version {
		t.Errorf("v = %d, want %d", rep.V, schema.Version)
	}
	if rep.Host != "box" {
		t.Errorf("host = %q, want box", rep.Host)
	}
	if rep.ConnectMS < 0 || rep.RoundTripMS < 0 {
		t.Errorf("connect_ms=%d round_trip_ms=%d, want non-negative", rep.ConnectMS, rep.RoundTripMS)
	}
	if rep.Samples == nil || rep.Samples.Sent != 5 || rep.Samples.Received != 5 || rep.Samples.Lost != 0 {
		t.Errorf("samples = %+v", rep.Samples)
	}
	if rep.Upload == nil || rep.Upload.Bytes != 64<<10 || rep.Upload.Mbps <= 0 {
		t.Errorf("upload = %+v", rep.Upload)
	}
	if rep.Verdict == nil || rep.Verdict.Status == "" || rep.Verdict.Summary == "" {
		t.Errorf("verdict = %+v", rep.Verdict)
	}
}

func TestHostTestPathAndRelayedVerdict(t *testing.T) {
	newTestHost(t)

	origInterval := hostPingInterval
	origPath := hostLinkPathFunc
	hostPingInterval = 0
	t.Cleanup(func() {
		hostPingInterval = origInterval
		hostLinkPathFunc = origPath
	})

	cases := []struct {
		name        string
		path        client.LinkPath
		wantLines   []string
		wantVerdict string
	}{
		{
			name: "tailscale relayed shows Try hint about UDP",
			path: client.LinkPath{
				Kind:      client.RouteTailnet,
				Summary:   "tailnet (relayed via fra)",
				Tailscale: &client.TailscalePath{Mode: "relayed", Relay: "fra", Peer: "box.example-tailnet.ts.net"},
			},
			wantLines: []string{
				"Path: tailnet (relayed via fra)\n",
				"Verdict: relayed via fra. Try: check that UDP is open so Tailscale can connect directly.\n",
			},
			wantVerdict: "warn",
		},
		{
			name: "ProxyJump chain printed in path line",
			path: client.LinkPath{
				Kind:      client.RouteJump,
				Summary:   "jump via bastion -> lab",
				ProxyJump: []string{"bastion", "lab"},
			},
			wantLines: []string{
				"Path: jump via bastion -> lab\n",
				"Verdict: steady link.\n",
			},
			wantVerdict: "good",
		},
		{
			name: "ProxyCommand IAP printed in path line",
			path: client.LinkPath{
				Kind:      client.RouteProxyCommand,
				Summary:   "proxy command (GCP IAP)",
				ProxyTool: "iap",
				ProxyBin:  "gcloud",
			},
			wantLines: []string{
				"Path: proxy command (GCP IAP)\n",
				"Verdict: steady link.\n",
			},
			wantVerdict: "good",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostLinkPathFunc = func(context.Context, client.Host) client.LinkPath { return tc.path }

			out := ok(t, "host", "test", "box")
			for _, want := range tc.wantLines {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}

			raw := okJSON(t, "host", "test", "box", "--json")
			checkJSON(t, "host test --json ("+tc.name+")", raw, false)
			if err := schema.ValidateCLIOutput("host_test", []byte(raw)); err != nil {
				t.Fatalf("schema.ValidateCLIOutput(host_test) failed: %v\n%s", err, raw)
			}
			var rep schema.HostTestResult
			if err := json.Unmarshal([]byte(raw), &rep); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if rep.V != schema.Version {
				t.Errorf("JSON v = %d, want %d", rep.V, schema.Version)
			}
			if rep.Samples != nil || rep.Upload != nil {
				t.Errorf("plain host test --json unexpectedly set samples=%+v upload=%+v", rep.Samples, rep.Upload)
			}
			if rep.Path == nil || rep.Path.Summary != tc.path.Summary {
				t.Errorf("JSON path = %+v, want summary %q", rep.Path, tc.path.Summary)
			}
			if rep.Verdict == nil || rep.Verdict.Status != tc.wantVerdict {
				t.Errorf("JSON verdict = %+v, want status %q", rep.Verdict, tc.wantVerdict)
			}
		})
	}
}

func TestHostTestSamplesValidation(t *testing.T) {
	newTestHost(t)
	for _, bad := range []string{"0", "-5", "501"} {
		got, code := lineErr(t, "host", "test", "box", "--samples", bad)
		if code != 2 || !strings.Contains(got, "--samples must be between 1 and 500") || !strings.Contains(got, "Try:") {
			t.Errorf("host test --samples %s = exit %d:\n%s", bad, code, got)
		}
	}
}

func TestHostTestSingleSampleSingularAndBudgetHandling(t *testing.T) {
	newTestHost(t)

	origInterval := hostPingInterval
	origSampleTimeout := hostSampleTimeout
	origBudget := hostSampleBudgetFunc
	origRT := hostRoundTripFunc
	hostPingInterval = 0
	t.Cleanup(func() {
		hostPingInterval = origInterval
		hostSampleTimeout = origSampleTimeout
		hostSampleBudgetFunc = origBudget
		hostRoundTripFunc = origRT
	})

	// Explicit --samples 1 uses singular "1 ping".
	out := ok(t, "host", "test", "box", "--samples", "1")
	if !strings.Contains(out, "Samples (1 ping): ") {
		t.Errorf("expected singular 'Samples (1 ping):', got:\n%s", out)
	}

	// All pings timing out under --samples 50 hits the sampling budget cleanly
	// and reports link_timeout with an actionable Try hint instead of
	// context.DeadlineExceeded (internal).
	hostSampleTimeout = 10 * time.Millisecond
	hostSampleBudgetFunc = func(int) time.Duration { return 35 * time.Millisecond }
	hostRoundTripFunc = func(_ *client.Conn, ctx context.Context) (time.Duration, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}

	got, code := lineErr(t, "host", "test", "box", "--samples", "50")
	if code == 0 || !strings.Contains(got, "did not answer") || !strings.Contains(got, "Try:") {
		t.Fatalf("all-timeout --samples 50 = exit %d:\n%s", code, got)
	}
	if strings.Contains(got, "context deadline exceeded") {
		t.Fatalf("all-timeout --samples 50 leaked raw DeadlineExceeded:\n%s", got)
	}

	cmd, err := line(t, "host", "test", "box", "--samples", "50", "--json")
	if err == nil {
		t.Fatal("all-timeout --samples 50 --json returned nil error")
	}
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "link_timeout" || ue.Hint == "" {
		t.Fatalf("all-timeout --samples 50 --json err = %v, want *UserError link_timeout with Hint", err)
	}
	var jbuf bytes.Buffer
	jcode := printErrorJSON(&jbuf, err, cmd, false)
	if jcode == 0 {
		t.Fatalf("all-timeout --samples 50 --json exited 0:\n%s", jbuf.String())
	}
	var errEnv struct {
		V     int       `json:"v"`
		Error errorJSON `json:"error"`
	}
	if err := json.Unmarshal(jbuf.Bytes(), &errEnv); err != nil {
		t.Fatalf("decode error JSON: %v\n%s", err, jbuf.String())
	}
	if errEnv.V != 1 || errEnv.Error.Code != "link_timeout" || errEnv.Error.Try == "" {
		t.Fatalf("error JSON = %+v, want v=1 code=link_timeout with Try hint", errEnv)
	}

	// Partial loss hitting budget still reports collected samples and a loss verdict.
	calls := 0
	hostRoundTripFunc = func(_ *client.Conn, ctx context.Context) (time.Duration, error) {
		calls++
		if calls <= 2 {
			return 15 * time.Millisecond, nil
		}
		<-ctx.Done()
		return 0, ctx.Err()
	}
	lossOut := ok(t, "host", "test", "box", "--samples", "50")
	if !strings.Contains(lossOut, "Samples (") || !strings.Contains(lossOut, "timed out") || !strings.Contains(lossOut, "Try:") {
		t.Fatalf("partial-loss --samples 50 output missing verdict/Try:\n%s", lossOut)
	}
}
