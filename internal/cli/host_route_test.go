package cli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestHostDoctorPrintsSSHRoute(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}

	cfgPath := filepath.Join(t.TempDir(), "ssh_config")
	cfg := `
Host direct-box
  HostName 192.0.2.10
  User dev

Host tailnet-box
  HostName work-box.example-tailnet.ts.net
  User dev

Host jump-box
  HostName jump.example.com
  User dev

Host office-box
  HostName 192.0.2.20
  User dev
  ProxyJump jump-box

Host cmd-box
  HostName 192.0.2.30
  User dev
  ProxyCommand ssh -W %h:%p jump-box
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		alias string
		want  string
	}{
		{"direct-box", "direct"},
		{"tailnet-box", "tailnet"},
		{"office-box", "jump via jump-box"},
		{"cmd-box", "proxy command"},
	} {
		t.Run(tc.alias, func(t *testing.T) {
			// Resolve with the real system ssh -G before newTestHost prepends
			// its fake ssh script to PATH.
			realPath := os.Getenv("PATH")
			newTestHost(t)
			orig := hostRouteFunc
			hostRouteFunc = func(ctx context.Context, _ client.Host) string {
				prev := os.Getenv("PATH")
				_ = os.Setenv("PATH", realPath)
				defer func() { _ = os.Setenv("PATH", prev) }()
				return client.HostRoute(ctx, client.Host{
					Name:      tc.alias,
					SSH:       tc.alias,
					SSHConfig: cfgPath,
				})
			}
			t.Cleanup(func() { hostRouteFunc = orig })

			out := ok(t, "host", "doctor", "box")
			wantLine := "route: " + tc.want + "\n"
			if !strings.Contains(out, wantLine) {
				t.Errorf("host doctor output lacks %q:\n%s", wantLine, out)
			}

			var d client.HostInfo
			if err := json.Unmarshal([]byte(okJSON(t, "host", "doctor", "box", "--json")), &d); err != nil {
				t.Fatalf("host doctor --json unmarshal: %v", err)
			}
			if d.Route != tc.want {
				t.Errorf("host doctor --json route = %q, want %q", d.Route, tc.want)
			}
		})
	}
}
