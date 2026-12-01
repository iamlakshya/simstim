package guest

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestVerifyGuestRunHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	ws := t.TempDir()
	script := filepath.Join(ws, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inspected := sandbox.InspectSetupScriptsContext(ctx, ws, ws)
	if inspected == nil || inspected.SetupSHA256 == "" {
		t.Fatalf("InspectSetupScripts = %+v", inspected)
	}

	hook, kind, skip := verifyGuestRunHook(ctx, StartReq{
		RunHook:        script,
		RunHookKind:    "setup",
		RunHookRoot:    ws,
		RunHookSHA256:  inspected.SetupSHA256,
		WorkspaceGuest: ws,
	})
	if hook != script || kind != "setup" || skip != "" {
		t.Fatalf("valid hook = (%q, %q, %q)", hook, kind, skip)
	}

	// Modified bytes must be skipped with a clear note.
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho tampered\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	hook, _, skip = verifyGuestRunHook(ctx, StartReq{
		RunHook:        script,
		RunHookKind:    "resume",
		RunHookRoot:    ws,
		RunHookSHA256:  inspected.SetupSHA256,
		WorkspaceGuest: ws,
	})
	if hook != "" || !strings.Contains(skip, "changed after the start") {
		t.Fatalf("tampered hook = (%q, %q), want skipped note", hook, skip)
	}

	// Path outside workspace root must be refused.
	hook, _, skip = verifyGuestRunHook(ctx, StartReq{
		RunHook:        "/etc/passwd",
		RunHookKind:    "setup",
		RunHookRoot:    ws,
		RunHookSHA256:  inspected.SetupSHA256,
		WorkspaceGuest: ws,
	})
	if hook != "" || !strings.Contains(skip, "leaves the session workspace") {
		t.Fatalf("outside hook = (%q, %q), want workspace refusal", hook, skip)
	}
}
