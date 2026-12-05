package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

type localShellTransport struct {
	home    string
	path    string
	lastCmd string
	mutate  func(cmd string) string
}

func (s *localShellTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("unused")
}

func (s *localShellTransport) Run(ctx context.Context, remote string, stdin io.Reader) ([]byte, error) {
	s.lastCmd = remote
	if s.mutate != nil {
		remote = s.mutate(remote)
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	env := []string{"HOME=" + s.home}
	if s.path != "" {
		env = append(env, "PATH="+s.path)
	} else {
		env = append(env, "PATH="+os.Getenv("PATH"))
	}
	cmd.Env = env
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (s *localShellTransport) ReachHint() string { return "check local shell" }

func TestUploadUsesShasumFallbackAndNoGNUQuietFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	sha256sumPath, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Skip("sha256sum not on PATH")
	}
	binDir := t.TempDir()
	for _, tool := range []string{"mkdir", "cat", "chmod", "mv", "rm", "ln"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not on PATH", tool)
		}
		if err := os.Symlink(p, filepath.Join(binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	// Provide only shasum (no sha256sum) to simulate macOS/BSD hosts.
	shasumShim := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-a\" ] && [ \"$2\" = \"256\" ]; then shift 2; exec %q \"$@\"; fi\nexit 2\n", sha256sumPath)
	if err := os.WriteFile(filepath.Join(binDir, "shasum"), []byte(shasumShim), 0o755); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	tr := &localShellTransport{home: home, path: binDir}
	payload := []byte("#!/bin/sh\necho ok\n")
	if err := upload(context.Background(), tr, "1.0.0-test", brand.HostBinary, payload, true); err != nil {
		t.Fatalf("upload with shasum fallback failed: %v", err)
	}
	if strings.Contains(tr.lastCmd, "--quiet") {
		t.Fatalf("upload command still uses GNU-only --quiet: %s", tr.lastCmd)
	}
	dst := filepath.Join(home, ".local", "share", brand.Name, "bin", "1.0.0-test", brand.HostBinary)
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("installed helper missing: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("installed helper = %q, want %q", got, payload)
	}
}

func TestUploadTrapRemovesTempFileOnFailureOrSignal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	for _, tc := range []struct {
		name   string
		mutate func(string) string
	}{
		{
			name: "failure after cat",
			mutate: func(cmd string) string {
				return strings.Replace(cmd, `chmod 755 "$t"`, `false`, 1)
			},
		},
		{
			name: "SIGTERM during upload",
			mutate: func(cmd string) string {
				return strings.Replace(cmd, `chmod 755 "$t"`, `kill -TERM $$`, 1)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			tr := &localShellTransport{home: home, mutate: tc.mutate}
			err := upload(context.Background(), tr, "1.0.0-trap", brand.HostBinary, []byte("helper-bytes"), false)
			if err == nil {
				t.Fatalf("upload(%s) unexpectedly succeeded", tc.name)
			}
			verDir := filepath.Join(home, ".local", "share", brand.Name, "bin", "1.0.0-trap")
			entries, rerr := os.ReadDir(verDir)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if len(entries) != 0 {
				t.Fatalf("leftover files in %s after %s: %v", verDir, tc.name, entries)
			}
		})
	}
}

func TestClassifyBridgeStartErrorQuotesHostNameInDoctorHint(t *testing.T) {
	pr, pw := io.Pipe()
	_ = pr.Close()
	proc := &staticStderrProc{stdin: pw, stderr: "boom: failed to start"}
	err := classifyBridgeStartError(context.Background(), Host{Name: "my box;id"}, proc, "check ssh", errors.New("eof"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "helper_failed" {
		t.Fatalf("classifyBridgeStartError = %v, want helper_failed UserError", err)
	}
	if !strings.Contains(ue.Hint, "host doctor 'my box;id'") {
		t.Fatalf("hint = %q, want shell-quoted host name", ue.Hint)
	}
}

type staticStderrProc struct {
	stdin  io.WriteCloser
	stderr string
}

func (p *staticStderrProc) Stdin() io.WriteCloser { return p.stdin }
func (p *staticStderrProc) Stdout() io.Reader     { return strings.NewReader("") }
func (p *staticStderrProc) Stderr() string        { return p.stderr }
func (p *staticStderrProc) Wait() error           { return errors.New("exit status 1") }
func (p *staticStderrProc) Kill()                 {}
