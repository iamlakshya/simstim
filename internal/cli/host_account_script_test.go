package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestHostAddAccountScriptPrint(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	t.Run("default account prints script on stdout and note on stderr without saving", func(t *testing.T) {
		out, errOut, err := runApart(t, "host", "add", "my-vps", "--account-script", "print")
		if err != nil {
			t.Fatalf("host add --account-script print: %v\nstderr: %s", err, errOut)
		}
		if !strings.HasPrefix(out, "#!/bin/sh\n") {
			t.Fatalf("stdout did not start with #!/bin/sh:\n%s", out)
		}
		if !strings.Contains(out, "Match User "+brand.Name) {
			t.Errorf("stdout missing default account Match User:\n%s", out)
		}
		if !strings.Contains(errOut, "SHA-256 ") || !strings.Contains(errOut, "undo.sh") {
			t.Errorf("stderr missing SHA-256 or undo path:\n%s", errOut)
		}
		hostsPath := filepath.Join(client.ConfigDir(), "hosts.toml")
		if _, statErr := os.Stat(hostsPath); !os.IsNotExist(statErr) {
			t.Errorf("hosts.toml was written by --account-script print")
		}
	})

	t.Run("custom account comes from user@address or ssh://user@address target", func(t *testing.T) {
		for _, target := range []string{"worker@203.0.113.10", "ssh://worker@203.0.113.10:2222"} {
			out, errOut, err := runApart(t, "host", "add", "my-vps", target, "--account-script", "print")
			if err != nil {
				t.Fatalf("custom account %q: %v\nstderr: %s", target, err, errOut)
			}
			if !strings.Contains(out, "Match User worker\n") {
				t.Errorf("%q stdout missing Match User worker:\n%s", target, out)
			}
			if !strings.Contains(out, "00-"+brand.Name+"-worker.conf") {
				t.Errorf("%q stdout missing custom drop-in name:\n%s", target, out)
			}
			if !strings.Contains(errOut, "account worker") {
				t.Errorf("%q stderr missing account worker:\n%s", target, errOut)
			}
		}
	})

	t.Run("missing name tailors Try hint without --local", func(t *testing.T) {
		got, code := lineErr(t, "host", "add", "--account-script", "print")
		if code != 2 || !strings.Contains(got, "needs a host name") || !strings.Contains(got, "--account-script print") || strings.Contains(got, "--local") {
			t.Errorf("missing name: exit %d\n%s", code, got)
		}
	})

	t.Run("rejects root, invalid account, bare target, bad value and conflicting flags", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{"root", []string{"host", "add", "my-vps", "root@203.0.113.10", "--account-script", "print"}, "cannot be root"},
			{"bad user", []string{"host", "add", "my-vps", "BadUser@203.0.113.10", "--account-script", "print"}, "not a valid Linux user name"},
			{"empty user", []string{"host", "add", "my-vps", "@203.0.113.10", "--account-script", "print"}, "empty account name"},
			{"bare target without @", []string{"host", "add", "my-vps", "worker", "--account-script", "print"}, "<account>@<address>"},
			{"empty addr", []string{"host", "add", "my-vps", "worker@", "--account-script", "print"}, "missing address"},
			{"bad mode", []string{"host", "add", "my-vps", "--account-script", "run"}, "must be print"},
			{"with local", []string{"host", "add", "--local", "--account-script", "print"}, "--local cannot be combined"},
			{"with root-step", []string{"host", "add", "my-vps", "--account-script", "print", "--root-step", "print"}, "--account-script cannot be combined with --root-step"},
			{"with host-key", []string{"host", "add", "my-vps", "--account-script", "print", "--host-key", "SHA256:abc"}, "--account-script cannot be combined with --host-key"},
			{"with ssh-config", []string{"host", "add", "my-vps", "--account-script", "print", "--ssh-config", "/tmp/ssh"}, "--account-script cannot be combined with --ssh-config"},
			{"with label", []string{"host", "add", "my-vps", "--account-script", "print", "--label", "env=dev"}, "--account-script cannot be combined with --label"},
			{"with yes", []string{"host", "add", "my-vps", "--account-script", "print", "--yes"}, "--account-script cannot be combined with --yes"},
			{"with provider-script", []string{"host", "add", "my-vps", "--account-script", "print", "--provider-script", "/bin/true"}, "--account-script cannot be combined with --provider-script"},
			{"with wake", []string{"host", "add", "my-vps", "--account-script", "print", "--wake"}, "--account-script cannot be combined with --wake"},
			{"with floor", []string{"host", "add", "my-vps", "--account-script", "print", "--floor", "process"}, "--account-script cannot be combined with --floor"},
			{"with images", []string{"host", "add", "my-vps", "--account-script", "print", "--images", "host"}, "--account-script cannot be combined with --images"},
			{"with no-sandbox", []string{"host", "add", "my-vps", "--account-script", "print", "--no-sandbox"}, "--account-script cannot be combined with --no-sandbox"},
			{"with trusted", []string{"host", "add", "my-vps", "--account-script", "print", "--trusted"}, "--account-script cannot be combined with --trusted"},
			{"with json", []string{"host", "add", "my-vps", "--account-script", "print", "--json"}, "--account-script cannot be combined with --json"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, code := lineErr(t, tc.args...)
				if code != 2 || !strings.Contains(got, tc.want) || !strings.Contains(got, "Try:") {
					t.Errorf("args %v: exit %d, want 2 with %q and Try:\n%s", tc.args, code, tc.want, got)
				}
			})
		}
	})

	t.Run("flag completion offers print", func(t *testing.T) {
		out, errOut, err := runApart(t, cobra.ShellCompRequestCmd, "host", "add", "--account-script", "")
		if err != nil {
			t.Fatalf("__complete host add --account-script: %v\nstderr: %s", err, errOut)
		}
		if !strings.Contains(out, "print\t") {
			t.Errorf("completion missing print:\n%s", out)
		}
	})

	t.Run("missing address hint uses fixed placeholder instead of unvalidated user", func(t *testing.T) {
		got, code := lineErr(t, "host", "add", "my-vps", "evil;rm -rf /@", "--account-script", "print")
		if code != 2 {
			t.Fatalf("missing address exit %d, want 2:\n%s", code, got)
		}
		if !strings.Contains(got, "worker@203.0.113.10") {
			t.Fatalf("hint missing fixed placeholder worker@203.0.113.10:\n%s", got)
		}
		if idx := strings.Index(got, "Try:"); idx >= 0 && strings.Contains(got[idx:], "evil;rm") {
			t.Fatalf("Try hint echoed unvalidated user input:\n%s", got)
		}
	})
}
