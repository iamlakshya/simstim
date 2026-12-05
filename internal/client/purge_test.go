package client_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestAgentLoginAllowlistProbeAndDelete(t *testing.T) {
	if _, err := client.ValidateAgentLoginFiles([]string{"~/.ssh/id_ed25519"}); err == nil {
		t.Fatal("ValidateAgentLoginFiles accepted arbitrary ~/.ssh key")
	}
	if _, err := client.ValidateAgentLoginFiles([]string{"~/.claude/../../etc/passwd"}); err == nil {
		t.Fatal("ValidateAgentLoginFiles accepted traversal path")
	}
	if runtime.GOOS == "windows" {
		t.Skip("homeShellTransport executes remote Linux /bin/sh commands locally; command generation is tested cross-platform in TestAgentLoginProbeAndDeleteCommands")
	}

	home := t.TempDir()
	cred := filepath.Join(home, ".claude", ".credentials.json")
	consoleDir := filepath.Join(home, ".config", "anthropic")
	consoleProfile := filepath.Join(consoleDir, "profile.json")
	keep := filepath.Join(home, ".ssh", "authorized_keys")
	for _, p := range []string{cred, consoleProfile, keep} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tr := &homeShellTransport{home: home}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := client.ProbeAgentLoginFiles(ctx, tr)
	if err != nil {
		t.Fatalf("ProbeAgentLoginFiles: %v", err)
	}
	wantFound := []string{"~/.claude/.credentials.json", "~/.config/anthropic/"}
	if !slices.Equal(found, wantFound) {
		t.Fatalf("ProbeAgentLoginFiles = %v, want %v", found, wantFound)
	}
	if err := client.DeleteAgentLoginFiles(ctx, tr, found); err != nil {
		t.Fatalf("DeleteAgentLoginFiles: %v", err)
	}
	if _, err := os.Stat(cred); !os.IsNotExist(err) {
		t.Errorf("login file still exists after delete: %v", err)
	}
	if _, err := os.Stat(consoleDir); !os.IsNotExist(err) {
		t.Errorf("login folder still exists after delete: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("authorized_keys was affected: %v", err)
	}
}

func TestAgentLoginDirectorySymlinkNotTraversed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("homeShellTransport executes remote Linux /bin/sh commands locally; symlink-safe command generation is tested cross-platform in TestAgentLoginProbeAndDeleteCommands")
	}
	home := t.TempDir()
	targetDir := t.TempDir()
	targetFile := filepath.Join(targetDir, "keep.txt")
	if err := os.WriteFile(targetFile, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(home, ".config", "anthropic")
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	tr := &homeShellTransport{home: home}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// ProbeAgentLoginFiles must not report a symlink as a credential directory.
	found, err := client.ProbeAgentLoginFiles(ctx, tr)
	if err != nil {
		t.Fatalf("ProbeAgentLoginFiles: %v", err)
	}
	if slices.Contains(found, "~/.config/anthropic/") {
		t.Fatalf("ProbeAgentLoginFiles reported symlinked folder: %v", found)
	}

	// Even if a compromised host reports ~/.config/anthropic/, DeleteAgentLoginFiles
	// must strip the trailing slash so rm -rf removes only the symlink itself and
	// leaves every file inside targetDir untouched.
	if err := client.DeleteAgentLoginFiles(ctx, tr, []string{"~/.config/anthropic/"}); err != nil {
		t.Fatalf("DeleteAgentLoginFiles: %v", err)
	}
	if _, err := os.Lstat(linkPath); !os.IsNotExist(err) {
		t.Errorf("symlink %s still exists after delete: %v", linkPath, err)
	}
	got, err := os.ReadFile(targetFile)
	if err != nil || string(got) != "precious" {
		t.Fatalf("symlink target file = %q (err=%v), want untouched %q", got, err, "precious")
	}
}

type stubLoginTransport struct {
	cmds []string
	out  []byte
}

func (s *stubLoginTransport) Run(_ context.Context, remote string, _ io.Reader) ([]byte, error) {
	s.cmds = append(s.cmds, remote)
	return s.out, nil
}

func (s *stubLoginTransport) Start(context.Context, string) (client.Proc, error) {
	return nil, os.ErrInvalid
}

func (s *stubLoginTransport) ReachHint() string { return "stub" }

func TestAgentLoginProbeAndDeleteCommands(t *testing.T) {
	ctx := context.Background()
	probeTr := &stubLoginTransport{
		out: []byte("~/.config/anthropic/\r\n~/.claude/.credentials.json\n"),
	}
	found, err := client.ProbeAgentLoginFiles(ctx, probeTr)
	if err != nil {
		t.Fatalf("ProbeAgentLoginFiles: %v", err)
	}
	wantFound := []string{"~/.claude/.credentials.json", "~/.config/anthropic/"}
	if !slices.Equal(found, wantFound) {
		t.Fatalf("ProbeAgentLoginFiles = %v, want %v", found, wantFound)
	}
	if len(probeTr.cmds) != 1 {
		t.Fatalf("probe cmd count = %d, want 1", len(probeTr.cmds))
	}
	probeCmd := probeTr.cmds[0]
	if strings.Contains(strings.ReplaceAll(probeCmd, `'%s\n'`, ""), `\`) {
		t.Fatalf("probe command leaked backslash: %s", probeCmd)
	}
	for _, wantSub := range []string{
		`[ ! -L "$HOME/"'.claude/.credentials.json' ] && [ -f "$HOME/"'.claude/.credentials.json' ]`,
		`[ ! -L "$HOME/"'.config/anthropic' ] && [ -d "$HOME/"'.config/anthropic' ]`,
	} {
		if !strings.Contains(probeCmd, wantSub) {
			t.Fatalf("probe command missing %s:\n%s", wantSub, probeCmd)
		}
	}

	// Untrusted host returning a path outside the allowlist must be refused.
	badTr := &stubLoginTransport{out: []byte("~/.ssh/id_ed25519\n")}
	if _, err := client.ProbeAgentLoginFiles(ctx, badTr); err == nil {
		t.Fatal("ProbeAgentLoginFiles accepted unallowlisted path from host")
	}

	// DeleteAgentLoginFiles must separate file/dir commands, strip trailing "/"
	// so rm -rf never traverses a directory symlink, and never emit backslashes.
	delTr := &stubLoginTransport{}
	if err := client.DeleteAgentLoginFiles(ctx, delTr, wantFound); err != nil {
		t.Fatalf("DeleteAgentLoginFiles: %v", err)
	}
	if len(delTr.cmds) != 1 {
		t.Fatalf("delete cmd count = %d, want 1", len(delTr.cmds))
	}
	wantDel := `rm -f -- "$HOME/"'.claude/.credentials.json' && rm -rf -- "$HOME/"'.config/anthropic'`
	if delTr.cmds[0] != wantDel {
		t.Fatalf("delete command = %q, want %q", delTr.cmds[0], wantDel)
	}
	if err := client.DeleteAgentLoginFiles(ctx, delTr, []string{"~/.ssh/id_ed25519"}); err == nil {
		t.Fatal("DeleteAgentLoginFiles accepted unallowlisted path")
	}
	if len(delTr.cmds) != 1 {
		t.Fatalf("refused DeleteAgentLoginFiles still invoked transport: %v", delTr.cmds)
	}
}

func TestRootStepRecordUndoAndQuoting(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	rec := client.RootStepRecord{
		Host:       "box",
		User:       "dev",
		Steps:      []string{"kvm-acl", "kvm-group"},
		UndoScript: "#!/bin/sh\nset -e\ngpasswd -d dev kvm\n",
	}
	if err := client.SaveRootSteps(rec); err != nil {
		t.Fatalf("SaveRootSteps: %v", err)
	}
	loaded, ok, err := client.LoadRootSteps("box")
	if err != nil || !ok || !slices.Equal(loaded.Steps, rec.Steps) {
		t.Fatalf("LoadRootSteps = %+v, ok=%v, err=%v", loaded, ok, err)
	}

	script := client.RootUndoScript(loaded)
	dir := t.TempDir()
	path, sha, err := client.WriteRootUndoScript(dir, "box", script)
	if err != nil {
		t.Fatalf("WriteRootUndoScript: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("undo script mode = %o, want 0600", fi.Mode().Perm())
	}
	if sha != client.ScriptSHA256(script) || len(sha) != 64 {
		t.Errorf("unexpected sha256 %q", sha)
	}

	// SingleQuotePOSIX must round-trip tricky characters through /bin/sh.
	quoted := client.SingleQuotePOSIX("echo 'hi' && printf '$(id)'")
	if !strings.HasPrefix(quoted, "'") || !strings.HasSuffix(quoted, "'") || !strings.Contains(quoted, `'\''`) {
		t.Errorf("SingleQuotePOSIX = %q", quoted)
	}

	if err := client.DeleteRootSteps("box"); err != nil {
		t.Fatalf("DeleteRootSteps: %v", err)
	}
	if _, ok, err := client.LoadRootSteps("box"); err != nil || ok {
		t.Fatalf("after delete = ok:%v err:%v", ok, err)
	}
}

func TestRecordRootStepsConcurrentAndBoundedRead(t *testing.T) {
	dir := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(dir, "cfg"),
		StateDir:  filepath.Join(dir, "state"),
		CacheDir:  filepath.Join(dir, "cache"),
	})

	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- st.RecordRootSteps(client.RootStepRecord{
				Host:       "box",
				User:       "dev",
				Steps:      []string{fmt.Sprintf("step-%02d", i)},
				UndoScript: fmt.Sprintf("#!/bin/sh\necho undo-%02d\nexit 0\n", i),
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RecordRootSteps: %v", err)
		}
	}
	got, ok, err := st.LoadRootSteps("box")
	if err != nil || !ok {
		t.Fatalf("LoadRootSteps = (%+v, %v, %v)", got, ok, err)
	}
	if len(got.Steps) != n {
		t.Fatalf("merged steps = %v (%d), want all %d steps preserved", got.Steps, len(got.Steps), n)
	}

	// Oversized root-steps record must be rejected by bounded reader.
	big := make([]byte, (1<<20)+16)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(st.RootStepsPath("box"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.LoadRootSteps("box"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadRootSteps oversized = %v, want size-limit error", err)
	}
}
