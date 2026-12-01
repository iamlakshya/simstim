package chv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestDriverOpenAndLifecycleStopDestroy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake ch-remote requires unix")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Stage a default runtime dir with a fake ch-remote script that answers
	// "info" while the API socket exists and deletes the socket on "power-button".
	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	toolsPath := filepath.Join(rp.Dir, "tools.erofs")
	if err := os.WriteFile(toolsPath, []byte("tools"), 0o444); err != nil {
		t.Fatal(err)
	}
	toolsJSON, _ := json.Marshal(microvm.ToolsRecord{
		Path:       toolsPath,
		RootHash:   strings.Repeat("a", 64),
		DataBlocks: 100,
	})
	if err := os.WriteFile(toolsPath+".json", toolsJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	fakeRemote := `#!/bin/sh
sock=""
cmd=""
while [ $# -gt 0 ]; do
  case "$1" in
    --api-socket) sock="$2"; shift 2;;
    *) cmd="$1"; shift;;
  esac
done
case "$cmd" in
  info)
    if [ -e "$sock" ]; then
      echo '{"state":"Running"}'
      exit 0
    fi
    exit 1
    ;;
  power-button|shutdown)
    rm -f "$sock"
    exit 0
    ;;
esac
exit 1
`
	if err := os.WriteFile(rp.CHRemote, []byte(fakeRemote), 0o755); err != nil {
		t.Fatal(err)
	}

	id := "life1234"
	if _, err := (Driver{}).Open(context.Background(), id); err == nil {
		t.Fatal("Open succeeded when VMM socket did not exist")
	}

	apiSock := paths.VMMSocket(id)
	vsockSock := paths.VsockSocket(id)
	diskPath := paths.SessionDisk(id)
	for _, p := range []string{apiSock, vsockSock, diskPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sb, err := (Driver{}).Open(context.Background(), id)
	if err != nil {
		t.Fatalf("Driver.Open: %v", err)
	}
	if _, err := sb.Start(context.Background()); err == nil {
		t.Fatal("Start on already-running OpenedSandbox unexpectedly succeeded")
	}
	if err := sb.Stop(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("OpenedSandbox.Stop: %v", err)
	}
	_ = sb.Wait()
	if err := sb.Destroy(); err != nil {
		t.Fatalf("OpenedSandbox.Destroy: %v", err)
	}
	for _, p := range []string{apiSock, vsockSock} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("socket %s still exists after Destroy: %v", p, err)
		}
	}
	if _, err := os.Stat(diskPath); err != nil {
		t.Errorf("session disk %s was removed by Destroy; stop/destroy must preserve it: %v", diskPath, err)
	}
}
