package client_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func testEd25519PubKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	spub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal ssh public key: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spub))) + " " + comment
}

func TestBuildAccountScriptDefaultsAndValidation(t *testing.T) {
	plan, err := client.BuildAccountScript("my-vps", "")
	if err != nil {
		t.Fatalf("BuildAccountScript default: %v", err)
	}
	if plan.Account != brand.Name {
		t.Fatalf("Account = %q, want %q", plan.Account, brand.Name)
	}
	wantDropIn := "/etc/ssh/sshd_config.d/00-" + brand.Name + ".conf"
	if plan.DropInPath != wantDropIn {
		t.Fatalf("DropInPath = %q, want %q", plan.DropInPath, wantDropIn)
	}
	if len(plan.ScriptSHA256) != 64 || plan.ScriptSHA256 != client.ScriptSHA256(plan.Script) {
		t.Fatalf("ScriptSHA256 mismatch: %q", plan.ScriptSHA256)
	}
	for _, want := range []string{
		"Match User " + brand.Name,
		"PubkeyAuthentication yes",
		"AuthenticationMethods publickey",
		"AuthorizedKeysFile .ssh/authorized_keys",
		"AllowTcpForwarding local",
		"AllowStreamLocalForwarding local",
		"PermitListen none",
		"PermitTunnel no",
		"AllowAgentForwarding no",
		"X11Forwarding no",
		"PermitUserRC no",
		"restrict,pty,port-forwarding",
		"sshd -T -C",
	} {
		if !strings.Contains(plan.Script, want) {
			t.Errorf("script missing %q", want)
		}
	}

	custom, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatalf("BuildAccountScript custom: %v", err)
	}
	if custom.DropInPath != "/etc/ssh/sshd_config.d/00-"+brand.Name+"-worker.conf" {
		t.Fatalf("custom DropInPath = %q", custom.DropInPath)
	}

	for _, bad := range []string{"root", "BadUser", "a;id", "../worker", "0user"} {
		if _, err := client.BuildAccountScript("my-vps", bad); err == nil {
			t.Errorf("BuildAccountScript(my-vps, %q) succeeded, want error", bad)
		}
	}
	for _, bad := range []string{"", "auto", "-bad", "bad/host"} {
		if _, err := client.BuildAccountScript(bad, "worker"); err == nil {
			t.Errorf("BuildAccountScript(%q, worker) succeeded, want error", bad)
		}
	}
}

func TestBuildAccountScriptPOSIXSyntax(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh syntax check is Unix-only")
	}
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}
	for name, sc := range map[string]string{"setup": plan.Script, "undo": plan.UndoScript} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, "sh", "-n")
		cmd.Stdin = strings.NewReader(sc)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("sh -n %s failed: %v\n%s", name, err, out)
		}
	}
}

type sandboxAccountOpts struct {
	includeLine  string // empty = omit Include; "default" = standard absolute Include
	sshdLines    string // overrides default sshd -T -C output when non-empty
	sshdOverride string // allowtcpforwarding value when sshdLines is empty (default "local")
	useraddFail  bool
	preGroup     string
}

func defaultSSHDTestOutput(tcpFwd string) string {
	if tcpFwd == "" {
		tcpFwd = "local"
	}
	return strings.Join([]string{
		"pubkeyauthentication yes",
		"authenticationmethods publickey",
		"authorizedkeysfile .ssh/authorized_keys",
		"allowtcpforwarding " + tcpFwd,
		"allowstreamlocalforwarding local",
		"permitlisten none",
		"permittunnel no",
		"allowagentforwarding no",
		"x11forwarding no",
		"permituserrc no",
	}, "\n") + "\n"
}

// sandboxAccountRoot builds a fake root filesystem and stubbed root commands
// so we can execute the generated setup and undo scripts end to end without
// needing root privileges.
func sandboxAccountRoot(t *testing.T, opts sandboxAccountOpts) (root, binDir string) {
	t.Helper()
	root = t.TempDir()
	binDir = filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"etc/ssh/sshd_config.d", "var/lib/systemd/linger", "home", "run/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sshdCfg := "# test sshd_config\n"
	switch opts.includeLine {
	case "":
	case "default":
		sshdCfg += "Include " + filepath.Join(root, "etc/ssh/sshd_config.d/*.conf") + "\n"
	default:
		sshdCfg += opts.includeLine + "\n"
	}
	if err := os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config"), []byte(sshdCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key.pub"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/passwd.fake"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	groupInit := ""
	if opts.preGroup != "" {
		groupInit = opts.preGroup + ":x:1001:\n"
	}
	if err := os.WriteFile(filepath.Join(root, "etc/group.fake"), []byte(groupInit), 0o644); err != nil {
		t.Fatal(err)
	}

	writeStub := func(name, body string) {
		t.Helper()
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("id", `
if [ "$1" = "-u" ] && [ "$#" -eq 1 ]; then echo 0; exit 0; fi
if [ "$1" = "-u" ] && [ "$#" -eq 2 ]; then
  grep -q "^$2:" "`+root+`/etc/passwd.fake" && { echo 1001; exit 0; }
  exit 1
fi
if [ "$1" = "-gn" ] && [ "$#" -eq 2 ]; then
  grep -q "^$2:" "`+root+`/etc/passwd.fake" && { echo "$2"; exit 0; }
  exit 1
fi
if [ "$1" = "-Gn" ] && [ "$#" -eq 2 ]; then
  grep -q "^$2:" "`+root+`/etc/passwd.fake" && { echo "$2"; exit 0; }
  exit 1
fi
exit 1
`)
	writeStub("getent", `
if [ "$1" = "passwd" ]; then
  grep "^$2:" "`+root+`/etc/passwd.fake" && exit 0
  exit 2
fi
if [ "$1" = "group" ]; then
  grep "^$2:" "`+root+`/etc/group.fake" && exit 0
  exit 2
fi
exit 2
`)
	useraddBody := `
while [ "$#" -gt 1 ]; do shift; done
acct="$1"
home="` + root + `/home/$acct"
mkdir -p "$home"
printf '%s:x:1001:1001::%s:/bin/sh\n' "$acct" "$home" >> "` + root + `/etc/passwd.fake"
if ! grep -q "^$acct:" "` + root + `/etc/group.fake"; then
  printf '%s:x:1001:\n' "$acct" >> "` + root + `/etc/group.fake"
fi
`
	if opts.useraddFail {
		useraddBody = "echo 'useradd: group exists' >&2\nexit 9\n"
	}
	writeStub("useradd", useraddBody)
	writeStub("usermod", `exit 0`)
	writeStub("userdel", `
while [ "$#" -gt 1 ]; do shift; done
acct="$1"
home=$(awk -F: -v u="$acct" '$1==u {print $6}' "`+root+`/etc/passwd.fake")
grep -v "^$acct:" "`+root+`/etc/passwd.fake" > "`+root+`/etc/passwd.fake.new" || true
mv "`+root+`/etc/passwd.fake.new" "`+root+`/etc/passwd.fake"
[ -n "$home" ] && rm -rf -- "$home"
`)
	writeStub("groupdel", `
acct="$1"
grep -v "^$acct:" "`+root+`/etc/group.fake" > "`+root+`/etc/group.fake.new" || true
mv "`+root+`/etc/group.fake.new" "`+root+`/etc/group.fake"
`)
	writeStub("chown", `exit 0`)
	writeStub("runuser", `
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--" ]; then shift; break; fi
  shift
done
exec "$@"
`)
	writeStub("install", `
dir=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) dir=1; shift ;;
    -m|-o|-g) shift 2 ;;
    *) break ;;
  esac
done
if [ "$dir" = "1" ]; then
  mkdir -p "$@"
else
  cp "$1" "$2"
fi
`)
	writeStub("find", `exit 0`)
	writeStub("pgrep", `exit 1`)
	writeStub("pkill", `exit 0`)
	writeStub("loginctl", `
case "$1" in
  enable-linger) : > "`+root+`/var/lib/systemd/linger/$2" ;;
  disable-linger) rm -f "`+root+`/var/lib/systemd/linger/$2" ;;
  terminate-user) ;;
esac
`)
	writeStub("systemctl", `exit 0`)
	writeStub("service", `exit 0`)
	realKeygen, _ := exec.LookPath("ssh-keygen")
	keygenBody := `if [ "$1" = "-lf" ] && [ "$2" = "-" ]; then `
	if realKeygen != "" {
		keygenBody += `exec "` + realKeygen + `" -lf -; `
	} else {
		keygenBody += `exit 0; `
	}
	keygenBody += "fi\n" + `echo "256 SHA256:TestHostFingerprint0123456789abcdef0123456 host (ED25519)"`
	writeStub("ssh-keygen", keygenBody)

	sshdOut := opts.sshdLines
	if sshdOut == "" {
		sshdOut = defaultSSHDTestOutput(opts.sshdOverride)
	}
	sshdOutPath := filepath.Join(root, "etc/sshd_effective.fake")
	if err := os.WriteFile(sshdOutPath, []byte(sshdOut), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStub("sshd", `
if [ "$1" = "-t" ]; then exit 0; fi
if [ "$1" = "-T" ]; then
  cat "`+sshdOutPath+`"
  exit 0
fi
exit 0
`)
	return root, binDir
}

func rewriteAccountScript(script, root string) string {
	const dropInPlaceholder = "__SSHD_DROPIN_DIR__"
	script = strings.ReplaceAll(script, "/var/lib/"+brand.Name, filepath.Join(root, "var/lib", brand.Name))
	script = strings.ReplaceAll(script, "/etc/ssh/sshd_config.d", dropInPlaceholder)
	script = strings.ReplaceAll(script, "/etc/ssh/sshd_config", filepath.Join(root, "etc/ssh/sshd_config"))
	script = strings.ReplaceAll(script, dropInPlaceholder, filepath.Join(root, "etc/ssh/sshd_config.d"))
	script = strings.ReplaceAll(script, "/etc/ssh/ssh_host_ed25519_key.pub", filepath.Join(root, "etc/ssh/ssh_host_ed25519_key.pub"))
	script = strings.ReplaceAll(script, "/var/lib/systemd/linger", filepath.Join(root, "var/lib/systemd/linger"))
	script = strings.ReplaceAll(script, "/run/systemd/system", filepath.Join(root, "run/systemd/system"))
	return script
}

func runSandboxedScript(t *testing.T, scriptPath, binDir string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmdArgs := append([]string{scriptPath}, args...)
	cmd := exec.CommandContext(ctx, "sh", cmdArgs...)
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestAccountScriptFreshAccountIdempotentAndExactUndo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}
	setupPath := filepath.Join(root, "setup.sh")
	if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(root, "laptop.pub")
	pubKey := testEd25519PubKey(t, "laptop@example")
	if err := os.WriteFile(pubPath, []byte(pubKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// First run creates account, key, drop-in, linger, and undo script.
	out, err := runSandboxedScript(t, setupPath, binDir, pubPath)
	if err != nil {
		t.Fatalf("first setup run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "SHA256:TestHostFingerprint") {
		t.Errorf("first setup output missing host key fingerprint:\n%s", out)
	}

	// Second run is idempotent: no duplicate key line, original state kept.
	out2, err := runSandboxedScript(t, setupPath, binDir, pubPath)
	if err != nil {
		t.Fatalf("second setup run failed: %v\n%s", err, out2)
	}
	authKeysPath := filepath.Join(root, "home/worker/.ssh/authorized_keys")
	akBytes, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	wantKeyLine := "restrict,pty,port-forwarding " + pubKey
	if got := strings.Count(string(akBytes), wantKeyLine); got != 1 {
		t.Fatalf("authorized_keys count = %d, want 1:\n%s", got, akBytes)
	}
	dropInPath := filepath.Join(root, "etc/ssh/sshd_config.d/00-"+brand.Name+"-worker.conf")
	if _, err := os.Stat(dropInPath); err != nil {
		t.Fatalf("drop-in missing: %v", err)
	}
	lingerPath := filepath.Join(root, "var/lib/systemd/linger/worker")
	if _, err := os.Stat(lingerPath); err != nil {
		t.Fatalf("linger missing: %v", err)
	}

	// Undo removes account, home, group, drop-in, linger, and state directory.
	undoPath := filepath.Join(root, "var/lib", brand.Name, "account/worker/undo.sh")
	undoOut, err := runSandboxedScript(t, undoPath, binDir)
	if err != nil {
		t.Fatalf("undo failed: %v\n%s", err, undoOut)
	}
	for _, gone := range []string{
		dropInPath,
		lingerPath,
		filepath.Join(root, "home/worker"),
		filepath.Join(root, "var/lib", brand.Name, "account/worker"),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("path still exists after undo: %s", gone)
		}
	}
	passwdBytes, _ := os.ReadFile(filepath.Join(root, "etc/passwd.fake"))
	if strings.Contains(string(passwdBytes), "worker:") {
		t.Errorf("worker account still in passwd after undo: %s", passwdBytes)
	}
	groupBytes, _ := os.ReadFile(filepath.Join(root, "etc/group.fake"))
	if strings.Contains(string(groupBytes), "worker:") {
		t.Errorf("worker group still in group after undo: %s", groupBytes)
	}
}

func TestAccountScriptPreExistingAccountNoTrailingNewlineAndDropInMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
	existingHome := filepath.Join(root, "home/worker")
	if err := os.MkdirAll(filepath.Join(existingHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Intentionally omit trailing newline from existing authorized_keys.
	existingKey := testEd25519PubKey(t, "existing@example")
	authKeysPath := filepath.Join(existingHome, ".ssh/authorized_keys")
	if err := os.WriteFile(authKeysPath, []byte(existingKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/passwd.fake"), []byte("worker:x:1001:1001::"+existingHome+":/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/group.fake"), []byte("worker:x:1001:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "var/lib/systemd/linger/worker"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-existing drop-in with mode 0644 must be restored with mode 0644 on undo.
	dropInPath := filepath.Join(root, "etc/ssh/sshd_config.d/00-"+brand.Name+"-worker.conf")
	const origDropIn = "# custom pre-existing drop-in\n"
	if err := os.WriteFile(dropInPath, []byte(origDropIn), 0o644); err != nil {
		t.Fatal(err)
	}

	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}
	setupPath := filepath.Join(root, "setup.sh")
	if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(root, "laptop.pub")
	newKey := testEd25519PubKey(t, "laptop@example")
	if err := os.WriteFile(pubPath, []byte(newKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if out, err := runSandboxedScript(t, setupPath, binDir, pubPath); err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	// Both keys must be on separate lines.
	akAfterSetup, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(akAfterSetup), "\n"), "\n")
	if len(lines) != 2 || lines[0] != existingKey || lines[1] != "restrict,pty,port-forwarding "+newKey {
		t.Fatalf("authorized_keys lines after setup = %q, want 2 separate lines", lines)
	}

	undoPath := filepath.Join(root, "var/lib", brand.Name, "account/worker/undo.sh")
	if out, err := runSandboxedScript(t, undoPath, binDir); err != nil {
		t.Fatalf("undo failed: %v\n%s", err, out)
	}

	// Pre-existing account, key, linger and 0644 drop-in stay intact.
	akBytes, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatalf("authorized_keys missing after undo on pre-existing account: %v", err)
	}
	if strings.TrimSpace(string(akBytes)) != existingKey {
		t.Fatalf("authorized_keys after undo = %q, want %q", string(akBytes), existingKey)
	}
	gotDropIn, err := os.ReadFile(dropInPath)
	if err != nil || string(gotDropIn) != origDropIn {
		t.Fatalf("restored drop-in = %q (err=%v), want %q", gotDropIn, err, origDropIn)
	}
	if fi, err := os.Stat(dropInPath); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("restored drop-in mode = %v (err=%v), want 0644", fi, err)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/systemd/linger/worker")); err != nil {
		t.Errorf("pre-existing linger file was removed by undo: %v", err)
	}
	passwdBytes, _ := os.ReadFile(filepath.Join(root, "etc/passwd.fake"))
	if !strings.Contains(string(passwdBytes), "worker:") {
		t.Errorf("pre-existing account was removed by undo")
	}
}

func TestAccountScriptSymlinkAndStateTrustRefusals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}
	pubKey := testEd25519PubKey(t, "laptop@example")

	t.Run("setup refuses symlinked ~/.ssh", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		existingHome := filepath.Join(root, "home/worker")
		victimDir := filepath.Join(root, "root_ssh")
		if err := os.MkdirAll(existingHome, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(victimDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(victimDir, "authorized_keys"), []byte("root-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victimDir, filepath.Join(existingHome, ".ssh")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/passwd.fake"), []byte("worker:x:1001:1001::"+existingHome+":/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(root, "laptop.pub")
		if err := os.WriteFile(pubPath, []byte(pubKey+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir, pubPath)
		if err == nil || !strings.Contains(out, "refusing symlink") {
			t.Fatalf("symlinked ~/.ssh: err=%v\n%s", err, out)
		}
		got, _ := os.ReadFile(filepath.Join(victimDir, "authorized_keys"))
		if string(got) != "root-key\n" {
			t.Fatalf("victim root authorized_keys was modified: %q", got)
		}
	})

	t.Run("undo refuses symlinked authorized_keys", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		existingHome := filepath.Join(root, "home/worker")
		if err := os.MkdirAll(filepath.Join(existingHome, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		authKeysPath := filepath.Join(existingHome, ".ssh/authorized_keys")
		if err := os.WriteFile(authKeysPath, []byte(testEd25519PubKey(t, "keep@example")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/passwd.fake"), []byte("worker:x:1001:1001::"+existingHome+":/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(root, "laptop.pub")
		if err := os.WriteFile(pubPath, []byte(pubKey+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := runSandboxedScript(t, setupPath, binDir, pubPath); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}

		// Attacker replaces authorized_keys with a symlink to a protected file before undo.
		victim := filepath.Join(root, "root_authorized_keys")
		if err := os.WriteFile(victim, []byte("root-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(authKeysPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, authKeysPath); err != nil {
			t.Fatal(err)
		}
		undoPath := filepath.Join(root, "var/lib", brand.Name, "account/worker/undo.sh")
		out, err := runSandboxedScript(t, undoPath, binDir)
		if err == nil || !strings.Contains(out, "refusing symlink") {
			t.Fatalf("undo on symlinked authorized_keys: err=%v\n%s", err, out)
		}
		got, _ := os.ReadFile(victim)
		if string(got) != "root-key\n" {
			t.Fatalf("victim file was modified by undo: %q", got)
		}
	})

	t.Run("setup refuses symlinked state file before sourcing", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		stateDir := filepath.Join(root, "var/lib", brand.Name, "account/worker")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		evil := filepath.Join(root, "evil_state")
		if err := os.WriteFile(evil, []byte("echo PWNED\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(evil, filepath.Join(stateDir, "state")); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir)
		if err == nil || strings.Contains(out, "PWNED") || !strings.Contains(out, "refusing unsafe state") {
			t.Fatalf("symlinked state file: err=%v\n%s", err, out)
		}
	})
}

func TestAccountScriptUndoWaitsForProcessesAndEscalatesToSIGKILL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}
	setupPath := filepath.Join(root, "setup.sh")
	if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := runSandboxedScript(t, setupPath, binDir); err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}

	// Simulate a lingering process that ignores SIGTERM and only exits after SIGKILL.
	aliveFlag := filepath.Join(root, "proc.alive")
	sigLog := filepath.Join(root, "signals.log")
	if err := os.WriteFile(aliveFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "pgrep"), []byte("#!/bin/sh\n[ -f \""+aliveFlag+"\" ] && exit 0\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "pkill"), []byte("#!/bin/sh\necho \"$1\" >> \""+sigLog+"\"\nif [ \"$1\" = \"-KILL\" ]; then rm -f \""+aliveFlag+"\"; fi\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Make userdel fail with exit 8 if the lingering process is still alive!
	if err := os.WriteFile(filepath.Join(binDir, "userdel"), []byte(`#!/bin/sh
if [ -f "`+aliveFlag+`" ]; then echo "userdel: user still running" >&2; exit 8; fi
while [ "$#" -gt 1 ]; do shift; done
acct="$1"
home=$(awk -F: -v u="$acct" '$1==u {print $6}' "`+root+`/etc/passwd.fake")
grep -v "^$acct:" "`+root+`/etc/passwd.fake" > "`+root+`/etc/passwd.fake.new" || true
mv "`+root+`/etc/passwd.fake.new" "`+root+`/etc/passwd.fake"
[ -n "$home" ] && rm -rf -- "$home"
`), 0o755); err != nil {
		t.Fatal(err)
	}

	undoPath := filepath.Join(root, "var/lib", brand.Name, "account/worker/undo.sh")
	if out, err := runSandboxedScript(t, undoPath, binDir); err != nil {
		t.Fatalf("undo failed waiting for processes: %v\n%s", err, out)
	}
	sigs, _ := os.ReadFile(sigLog)
	if !strings.Contains(string(sigs), "-TERM") || !strings.Contains(string(sigs), "-KILL") {
		t.Fatalf("signals log = %q, want both -TERM and -KILL", sigs)
	}
}

func TestAccountScriptIncludeVariantsAccessChecksAndRollbacks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("missing Include stops before mutating", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: ""})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir)
		if err == nil || !strings.Contains(out, "Include ") || !strings.Contains(out, "sshd_config.d/*.conf") {
			t.Fatalf("missing Include: err=%v\n%s", err, out)
		}
		if _, statErr := os.Stat(filepath.Join(root, "home/worker")); !os.IsNotExist(statErr) {
			t.Fatalf("account was created despite missing Include")
		}
	})

	for _, tc := range []struct {
		name string
		line string
	}{
		{"relative Include", "Include sshd_config.d/*.conf"},
		{"quoted Include", `Include "sshd_config.d/*.conf"`},
		{"equals separator", `Include = "sshd_config.d/*.conf"`},
		{"multi-argument Include", "Include /etc/ssh/custom.conf sshd_config.d/*.conf"},
	} {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: tc.line})
			setupPath := filepath.Join(root, "setup.sh")
			if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
				t.Fatal(err)
			}
			if out, err := runSandboxedScript(t, setupPath, binDir); err != nil {
				t.Fatalf("%s failed: %v\n%s", tc.name, err, out)
			}
		})
	}

	t.Run("failed useradd leaves no state and preserves pre-existing group", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{
			includeLine: "default",
			useraddFail: true,
			preGroup:    "worker",
		})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := runSandboxedScript(t, setupPath, binDir); err == nil {
			t.Fatal("setup succeeded despite failing useradd")
		}
		stateDir := filepath.Join(root, "var/lib", brand.Name, "account/worker")
		if _, statErr := os.Stat(stateDir); !os.IsNotExist(statErr) {
			t.Fatalf("state dir was left behind after failed first-run useradd")
		}
		groupBytes, _ := os.ReadFile(filepath.Join(root, "etc/group.fake"))
		if !strings.Contains(string(groupBytes), "worker:") {
			t.Fatalf("pre-existing group was deleted")
		}
	})

	t.Run("failed re-run restores immediate prior drop-in instead of deleting it", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		// First run succeeds with HAD_DROPIN=0.
		if out, err := runSandboxedScript(t, setupPath, binDir); err != nil {
			t.Fatalf("initial setup: %v\n%s", err, out)
		}
		dropIn := filepath.Join(root, "etc/ssh/sshd_config.d/00-"+brand.Name+"-worker.conf")
		workingBefore, err := os.ReadFile(dropIn)
		if err != nil {
			t.Fatal(err)
		}
		// Now simulate sshd -T -C mismatch on re-run.
		if err := os.WriteFile(filepath.Join(root, "etc/sshd_effective.fake"), []byte(defaultSSHDTestOutput("yes")), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir)
		if err == nil || !strings.Contains(out, "allowtcpforwarding local") {
			t.Fatalf("re-run override mismatch: err=%v\n%s", err, out)
		}
		workingAfter, err := os.ReadFile(dropIn)
		if err != nil {
			t.Fatalf("working drop-in was deleted on failed re-run: %v", err)
		}
		if string(workingAfter) != string(workingBefore) {
			t.Fatalf("working drop-in altered on failed re-run")
		}
	})

	for _, tc := range []struct {
		name  string
		lines string
		want  string
	}{
		{
			name:  "PubkeyAuthentication no rejected",
			lines: strings.Replace(defaultSSHDTestOutput("local"), "pubkeyauthentication yes", "pubkeyauthentication no", 1),
			want:  "pubkeyauthentication yes",
		},
		{
			name:  "AllowUsers excluding account rejected",
			lines: defaultSSHDTestOutput("local") + "allowusers alice\nallowusers bob\n",
			want:  "AllowUsers",
		},
		{
			name:  "DenyUsers matching account rejected",
			lines: defaultSSHDTestOutput("local") + "denyusers worker\n",
			want:  "DenyUsers",
		},
		{
			name:  "AllowGroups excluding account rejected",
			lines: defaultSSHDTestOutput("local") + "allowgroups wheel\n",
			want:  "AllowGroups",
		},
		{
			name:  "DenyGroups matching account rejected",
			lines: defaultSSHDTestOutput("local") + "denygroups worker\n",
			want:  "DenyGroups",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default", sshdLines: tc.lines})
			setupPath := filepath.Join(root, "setup.sh")
			if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
				t.Fatal(err)
			}
			out, err := runSandboxedScript(t, setupPath, binDir)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("%s: err=%v, want %q in output:\n%s", tc.name, err, tc.want, out)
			}
			dropIn := filepath.Join(root, "etc/ssh/sshd_config.d/00-"+brand.Name+"-worker.conf")
			if _, statErr := os.Stat(dropIn); !os.IsNotExist(statErr) {
				t.Fatalf("drop-in was not rolled back")
			}
		})
	}

	t.Run("AllowUsers including account and negated DenyUsers pass", func(t *testing.T) {
		lines := defaultSSHDTestOutput("local") + "allowusers alice\nallowusers worker@10.*\ndenyusers !worker\ndenyusers *\n"
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default", sshdLines: lines})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := runSandboxedScript(t, setupPath, binDir); err != nil {
			t.Fatalf("allowed user failed: %v\n%s", err, out)
		}
	})

	t.Run("public key with leading options is rejected", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		badPub := filepath.Join(root, "bad.pub")
		if err := os.WriteFile(badPub, []byte("command=\"id\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBadKey\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir, badPub)
		if err == nil || !strings.Contains(out, "raw OpenSSH public key") || !strings.Contains(out, "Try:") {
			t.Fatalf("bad pubkey: err=%v\n%s", err, out)
		}
		if _, statErr := os.Stat(filepath.Join(root, "home/worker")); !os.IsNotExist(statErr) {
			t.Fatalf("account was created despite invalid pubkey")
		}
	})
}

func TestAccountScriptLockingTryHintsAndSharedHelpers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}
	// Static checks: no bare "error:" exits left without Try: hints, and shared
	// find_sshd/reload_sshd/acquire_lock/die helpers appear in both scripts.
	for name, sc := range map[string]string{"setup": plan.Script, "undo": plan.UndoScript} {
		if strings.Contains(sc, `echo "error:`) {
			t.Errorf("%s script still contains bare echo \"error: without die/Try:", name)
		}
		if strings.Contains(sc, `rm -f -- "$LOCK_FILE"`) {
			t.Errorf("%s script must not unlink $LOCK_FILE under flock", name)
		}
		for _, helper := range []string{"die()", "find_sshd()", "reload_sshd()", "acquire_lock()", "release_lock()"} {
			if !strings.Contains(sc, helper) {
				t.Errorf("%s script missing shared helper %s", name, helper)
			}
		}
	}

	// FD 9 (root flock lockfile) must be closed before run_as_account,
	// reload_sshd and loginctl, and flock lockfile must not be unlinked on exit.
	t.Run("flock closes FD 9 in children and preserves lockfile inode", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		fdCheck := `
if (: >&9) 2>/dev/null || { [ -d "/proc/$$/fd" ] && [ -e "/proc/$$/fd/9" ]; }; then
  echo "FD 9 leaked to $0" >&2
  exit 42
fi
`
		runuserHit := filepath.Join(root, "runuser.checked")
		systemctlHit := filepath.Join(root, "systemctl.checked")
		loginctlHit := filepath.Join(root, "loginctl.checked")
		if err := os.WriteFile(filepath.Join(binDir, "runuser"), []byte("#!/bin/sh\n"+fdCheck+": > \""+runuserHit+"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\n"+fdCheck+": > \""+systemctlHit+"\"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "loginctl"), []byte("#!/bin/sh\n"+fdCheck+": > \""+loginctlHit+"\"\ncase \"$1\" in\n  enable-linger) : > \""+root+"/var/lib/systemd/linger/$2\" ;;\n  disable-linger) rm -f \""+root+"/var/lib/systemd/linger/$2\" ;;\n  terminate-user) ;;\nesac\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(root, "laptop.pub")
		if err := os.WriteFile(pubPath, []byte(testEd25519PubKey(t, "laptop@example")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := runSandboxedScript(t, setupPath, binDir, pubPath); err != nil {
			t.Fatalf("setup with FD 9 guard failed: %v\n%s", err, out)
		}
		for _, hit := range []string{runuserHit, systemctlHit, loginctlHit} {
			if _, err := os.Stat(hit); err != nil {
				t.Errorf("expected FD 9 guard stub to run (%s): %v", hit, err)
			}
		}

		if _, err := exec.LookPath("flock"); err == nil {
			lockFile := filepath.Join(root, "var/lib", brand.Name, "account", ".worker.lock")
			fiSetup, err := os.Stat(lockFile)
			if err != nil {
				t.Fatalf("lock file missing after flock setup (was unlinked): %v", err)
			}
			undoPath := filepath.Join(root, "var/lib", brand.Name, "account/worker/undo.sh")
			if out, err := runSandboxedScript(t, undoPath, binDir); err != nil {
				t.Fatalf("undo with FD 9 guard failed: %v\n%s", err, out)
			}
			fiUndo, err := os.Stat(lockFile)
			if err != nil {
				t.Fatalf("lock file missing after flock undo (was unlinked): %v", err)
			}
			if !os.SameFile(fiSetup, fiUndo) {
				t.Fatalf("lock file inode changed across setup and undo (unlinked and recreated)")
			}
		}
	})

	// Unreadable public key error prints both Error: and Try:.
	t.Run("unreadable pubkey prints Error and Try", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir, filepath.Join(root, "missing.pub"))
		if err == nil || !strings.Contains(out, "Error:") || !strings.Contains(out, "Try:") {
			t.Fatalf("missing pubkey = (err=%v, out=%q), want Error: and Try:", err, out)
		}
	})

	// Concurrent invocation is refused while the per-account lock is held.
	t.Run("concurrent lock refuses second setup and undo", func(t *testing.T) {
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		undoPath := filepath.Join(root, "undo-direct.sh")
		if err := os.WriteFile(undoPath, []byte(rewriteAccountScript(plan.UndoScript, root)), 0o700); err != nil {
			t.Fatal(err)
		}

		// Hold the per-account lock via a background flock (or pre-created lock dir
		// if flock is unavailable on PATH).
		acctBase := filepath.Join(root, "var/lib", brand.Name, "account")
		if err := os.MkdirAll(acctBase, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := exec.LookPath("flock"); err == nil {
			lockFile := filepath.Join(acctBase, ".worker.lock")
			readyFile := filepath.Join(root, "lock.ready")
			holdCtx, holdCancel := context.WithCancel(context.Background())
			defer holdCancel()
			holder := exec.CommandContext(holdCtx, "sh", "-c",
				`exec 9>>"$1"; flock -n 9 || exit 2; : > "$2"; sleep 30`, "_", lockFile, readyFile)
			if err := holder.Start(); err != nil {
				t.Fatalf("start lock holder: %v", err)
			}
			defer func() {
				holdCancel()
				_ = holder.Wait()
			}()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(readyFile); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err := os.Stat(readyFile); err != nil {
				t.Fatal("lock holder never acquired lock")
			}

			out, err := runSandboxedScript(t, setupPath, binDir)
			if err == nil || !strings.Contains(out, "already running") || !strings.Contains(out, "Try:") {
				t.Fatalf("contended setup = (err=%v, out=%q), want lock refusal with Try:", err, out)
			}
			outUndo, errUndo := runSandboxedScript(t, undoPath, binDir)
			if errUndo == nil || !strings.Contains(outUndo, "already running") || !strings.Contains(outUndo, "Try:") {
				t.Fatalf("contended undo = (err=%v, out=%q), want lock refusal with Try:", errUndo, outUndo)
			}
		} else {
			lockDir := filepath.Join(acctBase, ".worker.lock.d")
			if err := os.Mkdir(lockDir, 0o700); err != nil {
				t.Fatal(err)
			}
			out, err := runSandboxedScript(t, setupPath, binDir)
			if err == nil || !strings.Contains(out, "already running") || !strings.Contains(out, "Try:") {
				t.Fatalf("contended setup (mkdir fallback) = (err=%v, out=%q)", err, out)
			}
		}
	})

	// Shared filename sanitisation matches between AccountScriptFileName and WriteRootUndoScript.
	if got := client.AccountScriptFileName("..my/host.."); got != brand.Name+"-account-my-host.sh" {
		t.Fatalf("AccountScriptFileName(..my/host..) = %q, want %s-account-my-host.sh", got, brand.Name)
	}
	if got := client.AccountScriptFileName("..."); got != brand.Name+"-account-host.sh" {
		t.Fatalf("AccountScriptFileName(...) = %q, want %s-account-host.sh", got, brand.Name)
	}
	undoPath, _, err := client.WriteRootUndoScript(t.TempDir(), "..my/host..", "#!/bin/sh\n")
	if err != nil {
		t.Fatalf("WriteRootUndoScript: %v", err)
	}
	if base := filepath.Base(undoPath); base != brand.Name+"-root-undo-my-host.sh" {
		t.Fatalf("WriteRootUndoScript basename = %q, want %s-root-undo-my-host.sh", base, brand.Name)
	}
}

func TestAccountScriptHardeningValidationIntentReloadAndTempCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux account script execution is Unix-only")
	}
	plan, err := client.BuildAccountScript("my-vps", "worker")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("rejects structurally invalid OpenSSH public key before mutating", func(t *testing.T) {
		if _, err := exec.LookPath("ssh-keygen"); err != nil {
			t.Skip("ssh-keygen not installed")
		}
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		badPub := filepath.Join(root, "truncated.pub")
		if err := os.WriteFile(badPub, []byte("ssh-ed25519 AAAA\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir, badPub)
		if err == nil || !strings.Contains(out, "invalid OpenSSH public key") || !strings.Contains(out, "Try:") {
			t.Fatalf("truncated pubkey: err=%v\n%s", err, out)
		}
		if _, statErr := os.Stat(filepath.Join(root, "home/worker")); !os.IsNotExist(statErr) {
			t.Fatalf("account was created despite invalid public key")
		}
	})

	t.Run("records added key, account creation and linger intent before mutating", func(t *testing.T) {
		// 1. Pre-existing account: simulate run_as_account writing authorized_keys then aborting.
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		existingHome := filepath.Join(root, "home/worker")
		if err := os.MkdirAll(filepath.Join(existingHome, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		existingKey := testEd25519PubKey(t, "keep@example")
		authKeysPath := filepath.Join(existingHome, ".ssh/authorized_keys")
		if err := os.WriteFile(authKeysPath, []byte(existingKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/passwd.fake"), []byte("worker:x:1001:1001::"+existingHome+":/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/group.fake"), []byte("worker:x:1001:\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// runuser runs the command (writing authorized_keys) then exits 1 as if interrupted.
		if err := os.WriteFile(filepath.Join(binDir, "runuser"), []byte("#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\n\"$@\"\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		pubKey := testEd25519PubKey(t, "laptop@example")
		pubPath := filepath.Join(root, "laptop.pub")
		if err := os.WriteFile(pubPath, []byte(pubKey+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir, pubPath)
		if err == nil || !strings.Contains(out, "Try:") {
			t.Fatalf("interrupted key install: err=%v\n%s", err, out)
		}
		// Restore working runuser and run undo: the key written before abort MUST be removed.
		if err := os.WriteFile(filepath.Join(binDir, "runuser"), []byte("#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		undoPath := filepath.Join(root, "var/lib", brand.Name, "account/worker/undo.sh")
		if undoOut, err := runSandboxedScript(t, undoPath, binDir); err != nil {
			t.Fatalf("undo after interrupted key install: %v\n%s", err, undoOut)
		}
		gotAK, err := os.ReadFile(authKeysPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(gotAK)) != existingKey {
			t.Fatalf("authorized_keys after undo = %q, want only %q", string(gotAK), existingKey)
		}

		// 2. Fresh account: usermod failure keeps CREATED_ACCOUNT=1 and prints Try:.
		root2, binDir2 := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		if err := os.WriteFile(filepath.Join(binDir2, "usermod"), []byte("#!/bin/sh\necho 'usermod failed' >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		setup2 := filepath.Join(root2, "setup.sh")
		if err := os.WriteFile(setup2, []byte(rewriteAccountScript(plan.Script, root2)), 0o700); err != nil {
			t.Fatal(err)
		}
		out2, err := runSandboxedScript(t, setup2, binDir2)
		if err == nil || !strings.Contains(out2, "Error:") || !strings.Contains(out2, "Try:") {
			t.Fatalf("usermod failure = (err=%v, out=%q), want Error: and Try:", err, out2)
		}
		stateBytes, err := os.ReadFile(filepath.Join(root2, "var/lib", brand.Name, "account/worker/state"))
		if err != nil || !strings.Contains(string(stateBytes), "CREATED_ACCOUNT=1") {
			t.Fatalf("state after usermod failure = %q (err=%v), want CREATED_ACCOUNT=1", stateBytes, err)
		}

		// 3. Linger: loginctl creating linger then exiting non-zero keeps ENABLED_LINGER=1 and prints Try:.
		root3, binDir3 := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		if err := os.WriteFile(filepath.Join(binDir3, "loginctl"), []byte("#!/bin/sh\nif [ \"$1\" = \"enable-linger\" ]; then : > \""+root3+"/var/lib/systemd/linger/$2\"; exit 1; fi\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		setup3 := filepath.Join(root3, "setup.sh")
		if err := os.WriteFile(setup3, []byte(rewriteAccountScript(plan.Script, root3)), 0o700); err != nil {
			t.Fatal(err)
		}
		out3, err := runSandboxedScript(t, setup3, binDir3)
		if err == nil || !strings.Contains(out3, "Error:") || !strings.Contains(out3, "Try:") {
			t.Fatalf("loginctl failure = (err=%v, out=%q), want Error: and Try:", err, out3)
		}
		state3, err := os.ReadFile(filepath.Join(root3, "var/lib", brand.Name, "account/worker/state"))
		if err != nil || !strings.Contains(string(state3), "ENABLED_LINGER=1") {
			t.Fatalf("state after interrupted linger = %q (err=%v), want ENABLED_LINGER=1", state3, err)
		}
	})

	t.Run("reload_sshd fails with Try hint on service or systemctl reload error", func(t *testing.T) {
		// SysV service reload failure must not be suppressed.
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		if err := os.RemoveAll(filepath.Join(root, "run/systemd/system")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "service"), []byte("#!/bin/sh\nif [ \"$2\" = \"status\" ]; then exit 0; fi\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, setupPath, binDir)
		if err == nil || !strings.Contains(out, "Error:") || !strings.Contains(out, "Try:") {
			t.Fatalf("service reload failure = (err=%v, out=%q), want non-zero with Error: and Try:", err, out)
		}

		// systemd reload failure prints Error: and Try:.
		root2, binDir2 := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		if err := os.WriteFile(filepath.Join(binDir2, "systemctl"), []byte("#!/bin/sh\nif [ \"$1\" = \"is-active\" ]; then exit 0; fi\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		setup2 := filepath.Join(root2, "setup.sh")
		if err := os.WriteFile(setup2, []byte(rewriteAccountScript(plan.Script, root2)), 0o700); err != nil {
			t.Fatal(err)
		}
		out2, err := runSandboxedScript(t, setup2, binDir2)
		if err == nil || !strings.Contains(out2, "Error:") || !strings.Contains(out2, "Try:") {
			t.Fatalf("systemctl reload failure = (err=%v, out=%q), want non-zero with Error: and Try:", err, out2)
		}
	})

	t.Run("release_lock trap cleans DROPIN_PREV and TMP_KEYS on mid-step abort", func(t *testing.T) {
		// 1. Setup abort after creating DROPIN_PREV (pre-existing drop-in + chown failing on DROPIN.new).
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		dropIn := filepath.Join(root, "etc/ssh/sshd_config.d/00-"+brand.Name+"-worker.conf")
		if err := os.WriteFile(dropIn, []byte("# prev\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "chown"), []byte("#!/bin/sh\ncase \"$2\" in *.conf.new) exit 1 ;; esac\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := runSandboxedScript(t, setupPath, binDir); err == nil {
			t.Fatal("setup succeeded despite failing chown on DROPIN.new")
		}
		stateDir := filepath.Join(root, "var/lib", brand.Name, "account/worker")
		leftovers, _ := filepath.Glob(filepath.Join(stateDir, "dropin-prev.*"))
		if len(leftovers) != 0 {
			t.Fatalf("DROPIN_PREV leaked after mid-step abort: %v", leftovers)
		}

		// 2. Undo abort after creating TMP_KEYS (runuser fails during key filtering).
		root2, binDir2 := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		existingHome := filepath.Join(root2, "home/worker")
		if err := os.MkdirAll(filepath.Join(existingHome, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(existingHome, ".ssh/authorized_keys"), []byte(testEd25519PubKey(t, "keep@example")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root2, "etc/passwd.fake"), []byte("worker:x:1001:1001::"+existingHome+":/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root2, "etc/group.fake"), []byte("worker:x:1001:\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		setup2 := filepath.Join(root2, "setup.sh")
		if err := os.WriteFile(setup2, []byte(rewriteAccountScript(plan.Script, root2)), 0o700); err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(root2, "laptop.pub")
		if err := os.WriteFile(pubPath, []byte(testEd25519PubKey(t, "laptop@example")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := runSandboxedScript(t, setup2, binDir2, pubPath); err != nil {
			t.Fatalf("setup2 failed: %v\n%s", err, out)
		}
		if err := os.WriteFile(filepath.Join(binDir2, "runuser"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		undoPath := filepath.Join(root2, "var/lib", brand.Name, "account/worker/undo.sh")
		out, err := runSandboxedScript(t, undoPath, binDir2)
		if err == nil || !strings.Contains(out, "Try:") {
			t.Fatalf("undo with failing runuser = (err=%v, out=%q), want error with Try:", err, out)
		}
		stateDir2 := filepath.Join(root2, "var/lib", brand.Name, "account/worker")
		keyLeftovers, _ := filepath.Glob(filepath.Join(stateDir2, "keys.*"))
		if len(keyLeftovers) != 0 {
			t.Fatalf("TMP_KEYS leaked after undo abort: %v", keyLeftovers)
		}
	})

	t.Run("undo fails with Try hint and keeps state on sshd -t or disable-linger errors", func(t *testing.T) {
		// Pre-existing account where setup enabled linger (CREATED_ACCOUNT=0, ENABLED_LINGER=1, HAD_LINGER=0).
		root, binDir := sandboxAccountRoot(t, sandboxAccountOpts{includeLine: "default"})
		existingHome := filepath.Join(root, "home/worker")
		if err := os.MkdirAll(filepath.Join(existingHome, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/passwd.fake"), []byte("worker:x:1001:1001::"+existingHome+":/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/group.fake"), []byte("worker:x:1001:\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		setupPath := filepath.Join(root, "setup.sh")
		if err := os.WriteFile(setupPath, []byte(rewriteAccountScript(plan.Script, root)), 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := runSandboxedScript(t, setupPath, binDir); err != nil {
			t.Fatalf("setup failed: %v\n%s", err, out)
		}
		stateDir := filepath.Join(root, "var/lib", brand.Name, "account/worker")
		undoPath := filepath.Join(stateDir, "undo.sh")
		lingerPath := filepath.Join(root, "var/lib/systemd/linger/worker")

		// 1. sshd -t failure during undo must fail with Error:/Try: and retain STATE_DIR.
		if err := os.WriteFile(filepath.Join(binDir, "sshd"), []byte("#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then echo 'bad sshd_config' >&2; exit 255; fi\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		out, err := runSandboxedScript(t, undoPath, binDir)
		if err == nil || !strings.Contains(out, "Error:") || !strings.Contains(out, "Try:") {
			t.Fatalf("undo with failing sshd -t = (err=%v, out=%q), want non-zero with Error: and Try:", err, out)
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, "state")); statErr != nil {
			t.Fatalf("STATE_DIR was deleted despite sshd -t failure: %v", statErr)
		}
		if _, statErr := os.Stat(lingerPath); statErr != nil {
			t.Fatalf("linger was removed before sshd -t check failed: %v", statErr)
		}

		// 2. Restore sshd -t, fail loginctl disable-linger: must fail with Error:/Try: and retain STATE_DIR.
		if err := os.WriteFile(filepath.Join(binDir, "sshd"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "loginctl"), []byte("#!/bin/sh\nif [ \"$1\" = \"disable-linger\" ]; then echo 'logind unavailable' >&2; exit 1; fi\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		out, err = runSandboxedScript(t, undoPath, binDir)
		if err == nil || !strings.Contains(out, "Error:") || !strings.Contains(out, "Try:") {
			t.Fatalf("undo with failing disable-linger = (err=%v, out=%q), want non-zero with Error: and Try:", err, out)
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, "state")); statErr != nil {
			t.Fatalf("STATE_DIR was deleted despite disable-linger failure: %v", statErr)
		}
		if _, statErr := os.Stat(lingerPath); statErr != nil {
			t.Fatalf("linger unexpectedly removed when loginctl failed: %v", statErr)
		}

		// 3. Once loginctl succeeds, retrying undo completes cleanly and removes STATE_DIR.
		if err := os.WriteFile(filepath.Join(binDir, "loginctl"), []byte("#!/bin/sh\nif [ \"$1\" = \"disable-linger\" ]; then rm -f \""+lingerPath+"\"; fi\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := runSandboxedScript(t, undoPath, binDir); err != nil {
			t.Fatalf("retry undo failed: %v\n%s", err, out)
		}
		if _, statErr := os.Stat(lingerPath); !os.IsNotExist(statErr) {
			t.Fatalf("linger still exists after retry undo: %v", statErr)
		}
		if _, statErr := os.Stat(stateDir); !os.IsNotExist(statErr) {
			t.Fatalf("STATE_DIR still exists after retry undo: %v", statErr)
		}
	})
}
