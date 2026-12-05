package lima

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

func TestCheckSocketPathBoundaryAndEnv(t *testing.T) {
	inst := provider.MachineName("mac")
	suffixLen := len(string(filepath.Separator)) + len(inst) + len(string(filepath.Separator)) + len(sshSockTemplate)

	// Build LIMA_HOME values whose resulting socket paths have exact lengths 103 and 104.
	root, err := filepath.Abs(string(filepath.Separator) + "tmp")
	if err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(root, "l-")
	makeDir := func(wantSockLen int) string {
		pad := wantSockLen - suffixLen - len(prefix)
		if pad < 1 {
			t.Fatalf("suffixLen=%d leaves no room for prefix", suffixLen)
		}
		return prefix + strings.Repeat("a", pad)
	}

	dir103 := makeDir(maxSocketPath - 1)
	t.Setenv("LIMA_HOME", dir103)
	if err := CheckSocketPath(inst); err != nil {
		t.Fatalf("len=%d returned error: %v", maxSocketPath-1, err)
	}

	dir104 := makeDir(maxSocketPath)
	t.Setenv("LIMA_HOME", dir104)
	err = CheckSocketPath(inst)
	var ue *client.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("len=%d err = %#v, want *client.UserError", maxSocketPath, err)
	}
	wantSock := filepath.Join(dir104, inst, sshSockTemplate)
	if !strings.Contains(ue.Msg, wantSock) || !strings.Contains(ue.Msg, fmt.Sprintf("%d", len(wantSock))) {
		t.Errorf("msg = %q, want path %q and length %d", ue.Msg, wantSock, len(wantSock))
	}
	if ue.Hint != shortLimaHomeHint {
		t.Errorf("hint = %q, want %q", ue.Hint, shortLimaHomeHint)
	}

	// Long HOME with LIMA_HOME unset fails, and a short LIMA_HOME overrides it.
	longHome := prefix + strings.Repeat("h", 90)
	t.Setenv("HOME", longHome)
	t.Setenv("LIMA_HOME", "")
	err = CheckSocketPath(inst)
	if !errors.As(err, &ue) {
		t.Fatalf("long HOME err = %#v, want *client.UserError", err)
	}
	wantHomeSock := filepath.Join(longHome, ".lima", inst, sshSockTemplate)
	if !strings.Contains(ue.Msg, wantHomeSock) || !strings.Contains(ue.Msg, fmt.Sprintf("%d", len(wantHomeSock))) {
		t.Errorf("long HOME msg = %q, want path %q and length %d", ue.Msg, wantHomeSock, len(wantHomeSock))
	}

	t.Setenv("LIMA_HOME", string(filepath.Separator)+"tmp"+string(filepath.Separator)+"l")
	if err := CheckSocketPath(inst); err != nil {
		t.Fatalf("short LIMA_HOME with long HOME returned error: %v", err)
	}
}

func TestCreateChecksSocketPathBeforeLimactlCreate(t *testing.T) {
	dir := fakeLima(t, "darwin")
	longLimaHome := filepath.Join(dir, strings.Repeat("x", 90))
	t.Setenv("LIMA_HOME", longLimaHome)

	_, err := Provider{}.Create(context.Background(), provider.Request{Name: "mac"})
	var ue *client.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("Create err = %#v, want *client.UserError", err)
	}
	inst := provider.MachineName("mac")
	wantSock := filepath.Join(longLimaHome, inst, sshSockTemplate)
	if !strings.Contains(ue.Msg, wantSock) || !strings.Contains(ue.Msg, fmt.Sprintf("%d", len(wantSock))) {
		t.Errorf("msg = %q, want path %q and length %d", ue.Msg, wantSock, len(wantSock))
	}
	if ue.Hint != shortLimaHomeHint {
		t.Errorf("hint = %q, want %q", ue.Hint, shortLimaHomeHint)
	}
	for _, c := range calls(t, dir) {
		if len(c) > 0 && c[0] == "create" {
			t.Fatalf("limactl create was invoked despite overly long socket path: %q", c)
		}
	}
}
