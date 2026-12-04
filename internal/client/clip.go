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

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// MaxImage is the largest image pasted from the clipboard.
	MaxImage = 16 << 20
	// maxClipboardRawImageBytes caps uncompressed macOS TIFF and Windows DIB
	// clipboard data before converting to PNG in a bounded helper subprocess.
	maxClipboardRawImageBytes = 4 * MaxImage
	// maxImageDimension and maxImagePixels reject decompression-bomb images
	// whose encoded size is small but decoded dimensions are huge.
	maxImageDimension = 16384
	maxImagePixels    = 64_000_000
)

var (
	errClipboardTooLarge = errors.New("clipboard output exceeds limit")
	pngSignature         = []byte("\x89PNG\r\n\x1a\n")

	// Test hooks for bounded clipboard reads.
	clipRunTool = runBoundedToolResult
	clipGOOS    = func() string { return runtime.GOOS }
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

// runBoundedToolResult executes a local clipboard helper command in an owned
// process tree, capping captured stdout at limit bytes, killing the subprocess
// tree as soon as output overflows or ctx ends, and setting WaitDelay so
// inherited pipes cannot block past ctx.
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
	err := runOwnedCmd(cmd, time.Second, true)
	if w.over {
		return boundedToolResult{ran: true, tooLarge: true}
	}
	if err != nil {
		return boundedToolResult{ran: true}
	}
	return boundedToolResult{out: w.buf.Bytes(), ran: true, ok: true}
}

func clipboardTimeout() time.Duration {
	if clipGOOS() == "windows" {
		return 3 * time.Second
	}
	return time.Second
}

func linuxHasDisplay(ctx context.Context) bool {
	wayland, _ := lookupEnvFromContext(ctx, "WAYLAND_DISPLAY")
	x11, _ := lookupEnvFromContext(ctx, "DISPLAY")
	return wayland != "" || x11 != ""
}

func missingClipboardToolHint(ctx context.Context, imageOnly bool) string {
	wayland, _ := lookupEnvFromContext(ctx, "WAYLAND_DISPLAY")
	x11, _ := lookupEnvFromContext(ctx, "DISPLAY")
	switch {
	case wayland != "" && x11 == "":
		return "install wl-clipboard (wl-paste)"
	case x11 != "" && wayland == "":
		if imageOnly {
			return "install xclip"
		}
		return "install xclip or xsel"
	default:
		return "install wl-clipboard (Wayland) or xclip (X11)"
	}
}

func missingClipboardImageToolNotice(ctx context.Context) string {
	return fmt.Sprintf("cannot read clipboard images because no clipboard tool is installed. Try: %s.",
		missingClipboardToolHint(ctx, true))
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
}`, MaxImage, maxClipboardRawImageBytes, maxImageDimension, maxImagePixels)
	return []string{"osascript", "-l", "JavaScript", "-e", script}
}

func windowsClipboardTools(script string) [][]string {
	return [][]string{
		{"powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", script},
		{"pwsh", "-NoProfile", "-NonInteractive", "-STA", "-Command", script},
	}
}

func windowsClipboardImageScript() string {
	return fmt.Sprintf(`Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$maxBytes = %d
$maxRaw = %d
$maxDim = %d
$maxPixels = %d
$d = [System.Windows.Forms.Clipboard]::GetDataObject()
if ($null -eq $d) { exit 1 }
if ($d.GetDataPresent('PNG')) {
  $s = $d.GetData('PNG')
  if ($s -is [System.IO.Stream]) {
    try {
      if ($s.Length -gt 0 -and $s.Length -le $maxBytes) {
        $s.CopyTo([Console]::OpenStandardOutput())
        exit 0
      }
    } finally { $s.Dispose() }
  }
  exit 1
}
if (-not [System.Windows.Forms.Clipboard]::ContainsImage()) { exit 1 }
$dib = $d.GetData('DeviceIndependentBitmap')
if (-not ($dib -is [System.IO.Stream])) { exit 1 }
try {
  if ($dib.Length -lt 16 -or $dib.Length -gt $maxRaw) { exit 1 }
  $hdr = New-Object byte[] 16
  if ($dib.Read($hdr, 0, 16) -lt 16) { exit 1 }
  $w = [Math]::Abs([int64][BitConverter]::ToInt32($hdr, 4))
  $h = [Math]::Abs([int64][BitConverter]::ToInt32($hdr, 8))
  if ($w -le 0 -or $h -le 0 -or $w -gt $maxDim -or $h -gt $maxDim -or ($w * $h) -gt $maxPixels) { exit 1 }
} finally { $dib.Dispose() }
$img = [System.Windows.Forms.Clipboard]::GetImage()
if ($null -eq $img) { exit 1 }
try {
  if ($img.Width -gt 0 -and $img.Height -gt 0 -and $img.Width -le $maxDim -and $img.Height -le $maxDim -and ([int64]$img.Width * [int64]$img.Height) -le $maxPixels) {
    $ms = New-Object System.IO.MemoryStream
    try {
      $img.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
      if ($ms.Length -gt 0 -and $ms.Length -le $maxBytes) {
        $ms.Position = 0
        $ms.CopyTo([Console]::OpenStandardOutput())
        exit 0
      }
    } finally { $ms.Dispose() }
  }
} finally { $img.Dispose() }
exit 1`, MaxImage, maxClipboardRawImageBytes, maxImageDimension, maxImagePixels)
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
	img, _ := readClipboardImage(ctx)
	return img
}

func readClipboardImage(ctx context.Context) (img []byte, missingTool bool) {
	if p, _ := lookupEnvFromContext(ctx, brand.Env("TEST_CLIPBOARD_IMAGE")); p != "" {
		if b, err := readBoundedRegularFile(p, MaxImage); err == nil && len(b) > 0 && clipboardImageDimensionsOK(b) {
			return b, false
		}
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, clipboardTimeout())
	defer cancel()
	switch clipGOOS() {
	case "darwin":
		return clipboardImageDarwin(ctx), false
	case "linux":
		return clipboardImageLinux(ctx)
	case "windows":
		return clipboardImageWindows(ctx), false
	default:
		return nil, false
	}
}

func clipboardImageDarwin(ctx context.Context) []byte {
	res := clipRunTool(ctx, MaxImage, darwinClipboardImageArgv())
	if res.ok && isValidClipboardPNG(res.out) {
		return res.out
	}
	return nil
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
		anyRan = anyRan || res.ran
		if res.tooLarge || ctx.Err() != nil {
			return nil, false
		}
		if res.ok {
			if isValidClipboardPNG(res.out) {
				return res.out, false
			}
			return nil, false
		}
	}
	return nil, !anyRan && ctx.Err() == nil
}

func clipboardImageWindows(ctx context.Context) []byte {
	for _, argv := range windowsClipboardTools(windowsClipboardImageScript()) {
		res := clipRunTool(ctx, MaxImage, argv)
		if res.tooLarge || ctx.Err() != nil {
			return nil
		}
		if res.ok {
			if isValidClipboardPNG(res.out) {
				return res.out
			}
			return nil
		}
		if res.ran {
			return nil
		}
	}
	return nil
}
