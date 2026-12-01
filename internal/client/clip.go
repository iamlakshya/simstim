package client

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"runtime"
	"time"

	"golang.design/x/clipboard"

	"github.com/iamlakshya/simstim/internal/brand"
)

// MaxImage is the largest image pasted from the clipboard.
const MaxImage = 16 << 20

func lookupEnvFromContext(ctx context.Context, key string) (string, bool) {
	if fn := storeFromContext(ctx).Roots().LookupEnv; fn != nil {
		return fn(key)
	}
	return "", false
}

// runBoundedTool executes a local clipboard helper command, capping captured
// stdout at limit bytes and setting WaitDelay so inherited pipes cannot block
// past ctx's deadline.
func runBoundedTool(ctx context.Context, limit int, argv []string) ([]byte, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return nil, false
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stdout bytes.Buffer
	cmd.Stdout = &limitWriter{w: &stdout, n: limit}
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	if stdout.Len() > limit {
		return nil, false
	}
	return stdout.Bytes(), true
}

// ClipboardImage returns the PNG on the local clipboard, or nil if there is none.
//
// For end-to-end tests, <NAME>_TEST_CLIPBOARD_IMAGE names a file to use as the
// clipboard's image instead, so a test never touches the user's real clipboard.
func ClipboardImage(ctx context.Context) []byte {
	if p, _ := lookupEnvFromContext(ctx, brand.Env("TEST_CLIPBOARD_IMAGE")); p != "" {
		if b, err := readBoundedRegularFile(p, MaxImage); err == nil {
			return b
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := clipboard.Init(); err == nil {
		if b, err := clipboard.Read(ctx, clipboard.FmtImage); err == nil && len(b) > 0 && len(b) <= MaxImage {
			return b
		}
		if runtime.GOOS == "darwin" {
			return nil
		}
	}
	// Fallbacks for Linux desktops where the library cannot connect.
	for _, argv := range [][]string{
		{"wl-paste", "--no-newline", "--type", "image/png"},
		{"xclip", "-selection", "clipboard", "-t", "image/png", "-o"},
	} {
		out, ok := runBoundedTool(ctx, MaxImage, argv)
		if ok && len(out) > 8 && string(out[1:4]) == "PNG" {
			return out
		}
	}
	return nil
}
