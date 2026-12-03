package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"os/exec"
	"runtime"
	"time"

	"golang.design/x/clipboard"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// MaxImage is the largest image pasted from the clipboard.
	MaxImage = 16 << 20
	// maxClipboardTIFFBytes caps uncompressed macOS TIFF clipboard data before
	// converting to PNG in the bounded helper subprocess.
	maxClipboardTIFFBytes = 4 * MaxImage
	// maxImageDimension and maxImagePixels reject decompression-bomb images
	// whose encoded size is small but decoded dimensions are huge.
	maxImageDimension = 16384
	maxImagePixels    = 64_000_000
)

var (
	errClipboardTooLarge = errors.New("clipboard output exceeds limit")
	pngSignature         = []byte("\x89PNG\r\n\x1a\n")

	// clipLibGate keeps at most one fallback library clipboard read in flight so
	// a backend that ignores ctx cannot accumulate goroutines on repeated reads.
	clipLibGate = make(chan struct{}, 1)

	// Test hooks for bounded clipboard reads.
	clipRunTool = runBoundedToolResult
	clipGOOS    = func() string { return runtime.GOOS }
	clipReadLib = defaultClipReadLib
)

type boundedToolResult struct {
	out      []byte
	ran      bool
	tooLarge bool
	ok       bool
}

type boundedCancelWriter struct {
	buf    bytes.Buffer
	limit  int
	cancel context.CancelFunc
	over   bool
}

func (w *boundedCancelWriter) Write(p []byte) (int, error) {
	if w.over {
		return 0, errClipboardTooLarge
	}
	if len(p) > w.limit-w.buf.Len() {
		w.over = true
		if w.cancel != nil {
			w.cancel()
		}
		return 0, errClipboardTooLarge
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

func lookupEnvFromContext(ctx context.Context, key string) (string, bool) {
	if fn := storeFromContext(ctx).Roots().LookupEnv; fn != nil {
		return fn(key)
	}
	return "", false
}

// runBoundedTool executes a local clipboard helper command, capping captured
// stdout at limit bytes, killing the subprocess as soon as output overflows or
// ctx ends, and setting WaitDelay so inherited pipes cannot block past ctx.
func runBoundedTool(ctx context.Context, limit int, argv []string) ([]byte, bool) {
	res := runBoundedToolResult(ctx, limit, argv)
	if !res.ok {
		return nil, false
	}
	return res.out, true
}

func runBoundedToolResult(ctx context.Context, limit int, argv []string) boundedToolResult {
	if len(argv) == 0 || ctx.Err() != nil {
		return boundedToolResult{}
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return boundedToolResult{}
	}
	tctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(tctx, argv[0], argv[1:]...)
	w := &boundedCancelWriter{limit: limit, cancel: cancel}
	cmd.Stdin = nil
	cmd.Stdout = w
	cmd.Stderr = nil
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if w.over {
		return boundedToolResult{ran: true, tooLarge: true}
	}
	if err != nil {
		return boundedToolResult{ran: true}
	}
	return boundedToolResult{out: w.buf.Bytes(), ran: true, ok: true}
}

func defaultClipReadLib(ctx context.Context, format clipboard.Format, opts ...clipboard.Option) ([]byte, error) {
	if err := clipboard.Init(); err != nil {
		return nil, fmt.Errorf("init clipboard: %w", err)
	}
	b, err := clipboard.Read(ctx, format, opts...)
	if err != nil {
		return nil, fmt.Errorf("read clipboard: %w", err)
	}
	return b, nil
}

// readLibraryClipboard wraps the fallback clipboard library so callers honour
// ctx cancellation and byte limits even on platforms whose backend ignores ctx.
func readLibraryClipboard(ctx context.Context, limit int, fn func(context.Context) ([]byte, error)) ([]byte, bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	select {
	case clipLibGate <- struct{}{}:
	case <-ctx.Done():
		return nil, false
	}
	type libResult struct {
		data []byte
		err  error
	}
	done := make(chan libResult, 1)
	go func() {
		defer func() { <-clipLibGate }()
		data, err := fn(ctx)
		done <- libResult{data: data, err: err}
	}()
	select {
	case res := <-done:
		if res.err != nil || len(res.data) > limit {
			return nil, false
		}
		return res.data, true
	case <-ctx.Done():
		return nil, false
	}
}

func linuxClipboardTools(ctx context.Context, waylandArgv, xclipArgv, xselArgv []string) [][]string {
	wayland, _ := lookupEnvFromContext(ctx, "WAYLAND_DISPLAY")
	x11, _ := lookupEnvFromContext(ctx, "DISPLAY")
	var tools [][]string
	if wayland != "" && len(waylandArgv) > 0 {
		tools = append(tools, waylandArgv)
	}
	if x11 != "" {
		if len(xclipArgv) > 0 {
			tools = append(tools, xclipArgv)
		}
		if len(xselArgv) > 0 {
			tools = append(tools, xselArgv)
		}
	}
	if len(tools) == 0 {
		if len(waylandArgv) > 0 {
			tools = append(tools, waylandArgv)
		}
		if len(xclipArgv) > 0 {
			tools = append(tools, xclipArgv)
		}
		if len(xselArgv) > 0 {
			tools = append(tools, xselArgv)
		}
	}
	return tools
}

func darwinClipboardImageArgv() []string {
	script := fmt.Sprintf(`ObjC.import('AppKit');
const maxBytes = %d;
const maxRaw = %d;
const maxDim = %d;
const maxPixels = %d;
const pb = $.NSPasteboard.generalPasteboard;
const okDim = (data) => {
  const rep = $.NSBitmapImageRep.imageRepWithData(data);
  if (!rep || rep.isNil()) return null;
  const w = rep.pixelsWide;
  const h = rep.pixelsHigh;
  if (w <= 0 || h <= 0 || w > maxDim || h > maxDim || w * h > maxPixels) return null;
  return rep;
};
let png = pb.dataForType('public.png');
if (png && !png.isNil()) {
  if (png.length > 0 && png.length <= maxBytes && okDim(png)) {
    $.NSFileHandle.fileHandleWithStandardOutput.writeData(png);
  }
} else {
  const tiff = pb.dataForType('public.tiff');
  if (tiff && !tiff.isNil() && tiff.length > 0 && tiff.length <= maxRaw) {
    const rep = okDim(tiff);
    if (rep) {
      png = rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
      if (png && !png.isNil() && png.length > 0 && png.length <= maxBytes) {
        $.NSFileHandle.fileHandleWithStandardOutput.writeData(png);
      }
    }
  }
}`, MaxImage, maxClipboardTIFFBytes, maxImageDimension, maxImagePixels)
	return []string{"osascript", "-l", "JavaScript", "-e", script}
}

func dimensionsInRange(w, h uint64) bool {
	return w > 0 && h > 0 && w <= maxImageDimension && h <= maxImageDimension && w*h <= maxImagePixels
}

func pngDimensionsOK(b []byte) (checked, ok bool) {
	if len(b) < 24 || !bytes.Equal(b[:8], pngSignature) || string(b[12:16]) != "IHDR" {
		return false, false
	}
	w := uint64(binary.BigEndian.Uint32(b[16:20]))
	h := uint64(binary.BigEndian.Uint32(b[20:24]))
	return true, dimensionsInRange(w, h)
}

func clipboardImageDimensionsOK(b []byte) bool {
	if checked, ok := pngDimensionsOK(b); checked {
		return ok
	}
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(b)); err == nil {
		if cfg.Width <= 0 || cfg.Height <= 0 {
			return false
		}
		return dimensionsInRange(uint64(cfg.Width), uint64(cfg.Height))
	}
	return true
}

func isValidClipboardPNG(b []byte) bool {
	if len(b) == 0 || len(b) > MaxImage {
		return false
	}
	checked, ok := pngDimensionsOK(b)
	return checked && ok
}

// ClipboardImage returns the PNG on the local clipboard, or nil if there is none.
//
// For end-to-end tests, <NAME>_TEST_CLIPBOARD_IMAGE names a file to use as the
// clipboard's image instead, so a test never touches the user's real clipboard.
func ClipboardImage(ctx context.Context) []byte {
	if p, _ := lookupEnvFromContext(ctx, brand.Env("TEST_CLIPBOARD_IMAGE")); p != "" {
		if b, err := readBoundedRegularFile(p, MaxImage); err == nil && len(b) > 0 && clipboardImageDimensionsOK(b) {
			return b
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	switch clipGOOS() {
	case "darwin":
		if img, handled := clipboardImageDarwin(ctx); handled {
			return img
		}
	case "linux":
		if img, handled := clipboardImageLinux(ctx); handled {
			return img
		}
	}
	b, ok := readLibraryClipboard(ctx, MaxImage, func(rctx context.Context) ([]byte, error) {
		return clipReadLib(rctx, clipboard.FmtImage)
	})
	if ok && isValidClipboardPNG(b) {
		return b
	}
	return nil
}

func clipboardImageDarwin(ctx context.Context) ([]byte, bool) {
	res := clipRunTool(ctx, MaxImage, darwinClipboardImageArgv())
	if res.tooLarge || ctx.Err() != nil {
		return nil, true
	}
	if res.ok {
		if isValidClipboardPNG(res.out) {
			return res.out, true
		}
		return nil, true
	}
	return nil, res.ran
}

func clipboardImageLinux(ctx context.Context) ([]byte, bool) {
	anyRan := false
	for _, argv := range linuxClipboardTools(
		ctx,
		[]string{"wl-paste", "--no-newline", "--type", "image/png"},
		[]string{"xclip", "-selection", "clipboard", "-t", "image/png", "-o"},
		nil,
	) {
		res := clipRunTool(ctx, MaxImage, argv)
		if res.tooLarge || ctx.Err() != nil {
			return nil, true
		}
		if res.ok {
			if isValidClipboardPNG(res.out) {
				return res.out, true
			}
			return nil, true
		}
		anyRan = anyRan || res.ran
	}
	return nil, anyRan
}
