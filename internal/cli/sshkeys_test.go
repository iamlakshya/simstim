package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestConfigCheckSSHKeysAndNetworkAllow(t *testing.T) {
	validCfg := `
[sandbox]
ssh_keys = ["DEPLOY_KEY"]

[network]
allow = ["github.com:22"]

[secrets.DEPLOY_KEY]
run = "cat /tmp/deploy"
kind = "ssh-key"
on_hosts = ["box"]
`
	validHosts := `
[[host]]
name = "box"
ssh = "box"
[host.sandbox]
ssh_keys = ["!DEPLOY_KEY"]
`
	writeConfigFiles(t, validCfg, validHosts)
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 || errOut != "" || !strings.Contains(out, "no problems") {
		t.Fatalf("valid ssh_keys config: code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	invalidCfg := `
[sandbox]
ssh_keys = ["PLAIN_TOKEN", "UNKNOWN_KEY"]

[network]
allow = ["https://bad-host"]

[secrets.PLAIN_TOKEN]
run = "echo tok"

[secrets.BAD_KIND]
run = "echo x"
kind = "gpg"

[secrets.SSH_WITH_HTTP]
run = "echo x"
kind = "ssh-key"
hosts = ["api.example.com"]
`
	writeConfigFiles(t, invalidCfg, "")
	out, _, code = runConfigCheckMain(t, "config", "check")
	if code != 1 {
		t.Fatalf("invalid ssh_keys config: code=%d, want 1\n%s", code, out)
	}
	for _, want := range []string{
		"PLAIN_TOKEN is not an SSH key secret",
		`sandbox.ssh_keys names unknown secret "UNKNOWN_KEY"`,
		"https://bad-host",
		`kind must be "ssh-key"`,
		"cannot set hosts, header, format or route",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config check output missing %q:\n%s", want, out)
		}
	}
}

func TestNewSSHKeyGrantGateAndKindChecks(t *testing.T) {
	th := newTestHost(t)
	ranSentinel := filepath.Join(th.h.Home, "secret-ran")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(th.h.Home, "deploy_key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}

	writeSettings(t, `
[secrets]
PLAIN = "echo tok"

[secrets.DEPLOY_KEY]
run = "touch `+ranSentinel+`; cat `+keyFile+`"
kind = "ssh-key"
`)

	// 1. Passing --ssh-key on an unwalled session is refused (exit 2).
	if got, code := lineErr(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--ssh-key", "DEPLOY_KEY", "--", "sleep", "5"); code != 2 || !strings.Contains(got, "--ssh-key requires a walled session") {
		t.Fatalf("unwalled --ssh-key = %d:\n%s", code, got)
	}

	// 2. Passing a non-ssh-key secret to --ssh-key fails with ssh_key_kind (exit 2).
	if got, code := lineErr(t, "new", "box", "--detach", "--wall", "plain", "--ssh-key", "PLAIN", "--", "sleep", "5"); code != 2 || !strings.Contains(got, "PLAIN is not an SSH key") || !strings.Contains(got, `kind = "ssh-key"`) {
		t.Fatalf("ssh_key_kind = %d:\n%s", code, got)
	}

	// 3. Passing an ssh-key secret via --secret is refused (exit 2) so key never enters env.
	if got, code := lineErr(t, "new", "box", "--detach", "--wall", "plain", "--secret", "DEPLOY_KEY", "--", "sleep", "5"); code != 2 || !strings.Contains(got, `kind = "ssh-key"`) {
		t.Fatalf("ssh-key via --secret = %d:\n%s", code, got)
	}

	// 4. Untrusted host refuses with grant_refused (exit 5) BEFORE running secret command.
	if got, code := lineErr(t, "new", "box", "--detach", "--wall", "plain", "--ssh-key", "DEPLOY_KEY", "--", "sleep", "5"); code != 5 || !strings.Contains(got, "untrusted host") {
		t.Fatalf("untrusted grant gate = %d:\n%s", code, got)
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("secret command ran despite grant gate refusal")
	}
}

func TestDescribeSessionShowsSSHKeys(t *testing.T) {
	s := client.Session{
		ID:      "abcd2345",
		Name:    "deploy",
		Agent:   "claude",
		Cwd:     "/work",
		State:   "working",
		SSHKeys: []string{"DEPLOY_KEY"},
	}
	got := describeSession("box", s)
	if !strings.Contains(got, "ssh-key: DEPLOY_KEY") {
		t.Fatalf("describeSession missing 'ssh-key: DEPLOY_KEY':\n%s", got)
	}
}

func TestStartNewWithP114RequiresSSHKeysFeature(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("HOME", tmp)
	writeSettings(t, "[secrets.DEPLOY_KEY]\nrun = \"echo key\"\nkind = \"ssh-key\"\n")

	conn := &client.Conn{
		Host:     client.Host{Name: "old", Trusted: true},
		Features: []string{api.FeatureSFTP, api.FeatureSeed},
	}
	prep := &preparedSessionResources{
		CopyItems: []client.CopyInItem{{LocalPath: "/tmp/a", GuestPath: "/work/a"}},
	}
	_, err := startSessionWithResources(newCmd(), conn, conn.Host, client.NewArgs{
		Wall:    "process",
		SSHKeys: []string{"DEPLOY_KEY"},
		Secrets: map[string]api.Secret{"DEPLOY_KEY": "secret"},
	}, prep)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "wall_helper_old" {
		t.Fatalf("startSessionWithResources without ssh-key feature = %#v, want wall_helper_old", err)
	}
}
