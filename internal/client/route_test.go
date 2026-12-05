package client_test

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func cgnatTestIPv4(b, c, d byte) string {
	return netip.AddrFrom4([4]byte{100, b, c, d}).String()
}

func TestParseRouteOutputTable(t *testing.T) {
	cases := []struct {
		name     string
		out      string
		wantKind string
		wantVia  string
		wantStr  string
	}{
		{
			name:     "empty output returns empty route",
			out:      "",
			wantKind: "",
			wantStr:  "",
		},
		{
			name:     "direct IPv4",
			out:      "hostname 192.0.2.10\nport 22\nproxycommand none\n",
			wantKind: client.RouteDirect,
			wantStr:  "direct",
		},
		{
			name:     "direct DNS",
			out:      "hostname box.example.com\nproxyjump none\nproxycommand none\n",
			wantKind: client.RouteDirect,
			wantStr:  "direct",
		},
		{
			name:     "direct IPv6",
			out:      "hostname 2001:db8::10\n",
			wantKind: client.RouteDirect,
			wantStr:  "direct",
		},
		{
			name:     "tailnet IPv4 start of 100.64/10",
			out:      "hostname " + cgnatTestIPv4(64, 0, 1) + "\n",
			wantKind: client.RouteTailnet,
			wantStr:  "tailnet",
		},
		{
			name:     "tailnet IPv4 end of 100.64/10",
			out:      "hostname " + cgnatTestIPv4(127, 255, 254) + "\n",
			wantKind: client.RouteTailnet,
			wantStr:  "tailnet",
		},
		{
			name:     "just below 100.64/10 is direct",
			out:      "hostname " + cgnatTestIPv4(63, 255, 254) + "\n",
			wantKind: client.RouteDirect,
			wantStr:  "direct",
		},
		{
			name:     "just above 100.64/10 is direct",
			out:      "hostname " + cgnatTestIPv4(128, 0, 1) + "\n",
			wantKind: client.RouteDirect,
			wantStr:  "direct",
		},
		{
			name:     "tailnet IPv4-mapped IPv6",
			out:      "hostname [::ffff:" + cgnatTestIPv4(64, 10, 5) + "]\n",
			wantKind: client.RouteTailnet,
			wantStr:  "tailnet",
		},
		{
			name:     "tailnet IPv6 ULA",
			out:      "hostname fd7a:115c:a1e0::42\n",
			wantKind: client.RouteTailnet,
			wantStr:  "tailnet",
		},
		{
			name:     "tailnet MagicDNS name",
			out:      "hostname work-box.example-tailnet.ts.net\n",
			wantKind: client.RouteTailnet,
			wantStr:  "tailnet",
		},
		{
			name:     "tailnet MagicDNS uppercase with trailing dot",
			out:      "hostname WORK-BOX.EXAMPLE-TAILNET.TS.NET.\n",
			wantKind: client.RouteTailnet,
			wantStr:  "tailnet",
		},
		{
			name:     "non-tailnet suffix ending in ts.net",
			out:      "hostname my-notts.net\n",
			wantKind: client.RouteDirect,
			wantStr:  "direct",
		},
		{
			name:     "single ProxyJump",
			out:      "hostname 192.0.2.20\nproxyjump jump-box\nproxycommand none\n",
			wantKind: client.RouteJump,
			wantVia:  "jump-box",
			wantStr:  "jump via jump-box",
		},
		{
			name:     "multi-hop ProxyJump",
			out:      "hostname 192.0.2.21\nproxyjump hop1,dev@hop2:2222\n",
			wantKind: client.RouteJump,
			wantVia:  "hop1,dev@hop2:2222",
			wantStr:  "jump via hop1,dev@hop2:2222",
		},
		{
			name:     "ProxyJump wins over tailnet hostname",
			out:      "hostname " + cgnatTestIPv4(64, 0, 10) + "\nproxyjump bastion\n",
			wantKind: client.RouteJump,
			wantVia:  "bastion",
			wantStr:  "jump via bastion",
		},
		{
			name:     "ProxyCommand",
			out:      "hostname 192.0.2.30\nproxycommand ssh -W %h:%p bastion\n",
			wantKind: client.RouteProxyCommand,
			wantStr:  "proxy command",
		},
		{
			name:     "ProxyJump none with ProxyCommand",
			out:      "hostname 192.0.2.30\nproxyjump none\nproxycommand cloudflared access ssh --hostname %h\n",
			wantKind: client.RouteProxyCommand,
			wantStr:  "proxy command",
		},
		{
			name:     "control characters stripped from ProxyJump alias",
			out:      "hostname 192.0.2.20\nproxyjump jump\x07\x1b-box\n",
			wantKind: client.RouteJump,
			wantVia:  "jump-box",
			wantStr:  "jump via jump-box",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := client.ParseRouteOutput([]byte(tc.out))
			if err != nil {
				t.Fatalf("ParseRouteOutput: %v", err)
			}
			if got.Kind != tc.wantKind || got.Via != tc.wantVia || got.String() != tc.wantStr {
				t.Errorf("ParseRouteOutput = %+v (%q), want kind=%q via=%q str=%q",
					got, got.String(), tc.wantKind, tc.wantVia, tc.wantStr)
			}
		})
	}
}

func TestResolveHostRouteWithRealSSHConfig(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	// Exercise the four ssh_config shapes documented in
	// docs/how-to/reach-a-host-behind-nat.md plus an explicit ProxyCommand.
	cfgPath := filepath.Join(t.TempDir(), "ssh_config")
	cfg := fmt.Sprintf(`
Host direct-box
  HostName 192.0.2.10
  User dev
  IdentitiesOnly yes

Host tailnet-box
  HostName work-box.example-tailnet.ts.net
  User dev

Host tailnet-ip
  HostName %s
  User dev

Host jump-box
  HostName jump.example.com
  User dev
  ServerAliveInterval 15
  ServerAliveCountMax 3

Host office-box
  HostName 192.0.2.20
  User dev
  ProxyJump jump-box

Host rendezvous
  HostName rendezvous.example.com
  User dev
  ServerAliveInterval 15
  ServerAliveCountMax 3

Host nat-box
  HostName 127.0.0.1
  Port 2222
  User dev
  HostKeyAlias nat-box
  ProxyJump rendezvous

Host iap-box
  HostName 192.0.2.30
  User dev
  ProxyCommand ssh -W %%h:%%p jump-box
`, cgnatTestIPv4(64, 2, 15))
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, tc := range []struct {
		alias string
		want  string
	}{
		{"direct-box", "direct"},
		{"tailnet-box", "tailnet"},
		{"tailnet-ip", "tailnet"},
		{"office-box", "jump via jump-box"},
		{"nat-box", "jump via rendezvous"},
		{"iap-box", "proxy command"},
	} {
		h := client.Host{Name: tc.alias, SSH: tc.alias, SSHConfig: cfgPath}
		got, err := client.ResolveHostRoute(ctx, h)
		if err != nil {
			t.Fatalf("ResolveHostRoute(%s): %v", tc.alias, err)
		}
		if got.String() != tc.want {
			t.Errorf("ResolveHostRoute(%s) = %q, want %q", tc.alias, got.String(), tc.want)
		}
	}

	// Non-SSH provider hosts return an empty route without calling ssh.
	dockerHost := client.Host{Name: "dk", Machine: &client.Machine{Provider: "docker", ID: "dk-1"}}
	if got := client.HostRoute(ctx, dockerHost); got != "" {
		t.Errorf("HostRoute(docker) = %q, want empty", got)
	}
}
