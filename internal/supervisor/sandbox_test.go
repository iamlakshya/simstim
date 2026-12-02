package supervisor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestSelectRunTargetRejectsMissingAndUnknownWallDriver(t *testing.T) {
	home := testhome.TempDir(t, "drv-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	cases := []struct {
		name string
		wall *host.WallRecord
	}{
		{name: "nil wall", wall: nil},
		{name: "empty driver", wall: &host.WallRecord{Level: "microvm", Driver: ""}},
		{name: "unknown driver", wall: &host.WallRecord{Level: "microvm", Driver: "future-vmm-v9"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := host.NewID()
			now := time.Now().UTC()
			m := &host.Manifest{
				Schema:    1,
				ID:        id,
				Name:      "bad-driver",
				CreatedAt: now,
				Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
				Cwd:       home,
				Status:    host.Status{State: host.StateStarting, Since: now},
				Wall:      tc.wall,
			}
			_, _, _, err := selectRunTarget(id, "/bin/true", m)
			if err == nil {
				t.Fatal("selectRunTarget succeeded for invalid wall driver, want wall_unavailable error")
			}
			var perr *proto.Error
			if !errors.As(err, &perr) {
				t.Fatalf("err = %T (%v), want *proto.Error", err, err)
			}
			if perr.Code != "wall_unavailable" {
				t.Fatalf("code = %q, want wall_unavailable", perr.Code)
			}
			if perr.Hint == "" {
				t.Fatalf("expected non-empty hint on %+v", perr)
			}
		})
	}

	// Explicit "plain" must still select plainSandbox.
	sb, _, isMicroVM, err := selectRunTarget("plna2345", "/bin/true", &host.Manifest{
		ID:   "plna2345",
		Wall: &host.WallRecord{Level: "process", Driver: "plain"},
	})
	if err != nil || isMicroVM {
		t.Fatalf("explicit plain = (sb=%T, microVM=%v, err=%v), want plainSandbox", sb, isMicroVM, err)
	}
	if _, ok := sb.(*plainSandbox); !ok {
		t.Fatalf("explicit plain sandbox type = %T, want *plainSandbox", sb)
	}
}

func TestPlainSandboxKillDoesNotSignalAfterReap(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	tmp := testhome.TempDir(t, "plain-")
	fakeHelper := filepath.Join(tmp, "helper.sh")
	if err := os.WriteFile(fakeHelper, []byte("#!"+sh+"\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	var killCalls atomic.Int32
	sb := NewPlainSandbox("pln12345", fakeHelper, filepath.Join(tmp, "guest")).(*plainSandbox)
	sb.killGroupFn = func(int) error {
		killCalls.Add(1)
		return nil
	}

	conn, err := sb.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		_ = sb.Destroy()
	})

	_ = sb.Wait()
	if pid := sb.proc.PID(); pid != 0 {
		t.Fatalf("proc.PID() after Wait = %d, want 0", pid)
	}
	if err := sb.Kill(); err != nil {
		t.Fatalf("Kill after Wait: %v", err)
	}
	if err := sb.Stop(context.Background(), 100*time.Millisecond); err != nil {
		t.Fatalf("Stop after Wait: %v", err)
	}
	if killCalls.Load() != 0 {
		t.Fatalf("killGroupFn called %d times after reap, want 0", killCalls.Load())
	}
}
