package client

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/diag"
)

// maxClipboardText caps text read from the local clipboard or primary
// selection when checking whether a paste matches clipboard text.
const maxClipboardText = 1 << 20

// A paste is not a drag (spec 7.6). A terminal sends a file that the user
// drags onto it, and the text that the user pastes, the same way: as a
// paste of the text. A drag puts nothing on the clipboard. So when a paste
// that names files is the text on the local clipboard, or on the primary
// selection, it is a paste of that text, wherever the text came from, and
// the client uploads nothing. This needs no parsing of any terminal's
// output. A write to the clipboard between the paste and this read can
// still make a paste look like a drag: the hash check of the paste guard
// covers that for the readings that it names.

// clipboardTexts returns every text that a read returned: the local
// clipboard's and, on Linux, the primary selection's. Each counts on its
// own, so the primary selection counts when the clipboard cannot be read,
// and the other way round. No text means that neither could be read.
//
// For tests, <NAME>_TEST_CLIPBOARD_TEXT names a file that holds the
// clipboard's text, and <NAME>_TEST_PRIMARY_TEXT one that holds the primary
// selection's, so a test never touches the user's clipboard. A missing
// file is a read that failed.
func clipboardTexts(ctx context.Context) []string {
	texts, _ := readClipboardTexts(ctx)
	return texts
}

func readClipboardTexts(ctx context.Context) (texts []string, missingTool bool) {
	if texts, ok := clipboardTextsFromTestFiles(ctx); ok {
		return texts, false
	}
	ctx, cancel := context.WithTimeout(ctx, clipboardTimeout())
	defer cancel()
	switch clipGOOS() {
	case "darwin":
		return clipboardTextsDarwin(ctx), false
	case "linux":
		return clipboardTextsLinux(ctx)
	case "windows":
		return clipboardTextsWindows(ctx), false
	default:
		return nil, false
	}
}

func clipboardTextsFromTestFiles(ctx context.Context) ([]string, bool) {
	p, set := lookupEnvFromContext(ctx, brand.Env("TEST_CLIPBOARD_TEXT"))
	if !set {
		return nil, false
	}
	var texts []string
	primaryPath, _ := lookupEnvFromContext(ctx, brand.Env("TEST_PRIMARY_TEXT"))
	for _, f := range []string{p, primaryPath} {
		if f == "" {
			continue
		}
		if b, err := readBoundedRegularFile(f, maxClipboardText); err == nil {
			texts = append(texts, string(b))
		}
	}
	return texts, true
}

func clipboardTextsDarwin(ctx context.Context) []string {
	res := clipRunTool(ctx, maxClipboardText, []string{"pbpaste"})
	if res.ok {
		return []string{string(res.out)}
	}
	return nil
}

func windowsClipboardTextScript() string {
	return fmt.Sprintf(`Add-Type -AssemblyName System.Windows.Forms
$maxBytes = %d
if (-not [System.Windows.Forms.Clipboard]::ContainsText()) { exit 1 }
$t = [System.Windows.Forms.Clipboard]::GetText()
if ($t.Length -gt $maxBytes -or [System.Text.Encoding]::UTF8.GetByteCount($t) -gt $maxBytes) { exit 2 }
$b = [System.Text.Encoding]::UTF8.GetBytes($t)
[Console]::OpenStandardOutput().Write($b, 0, $b.Length)`, maxClipboardText)
}

func clipboardTextsWindows(ctx context.Context) []string {
	for _, argv := range windowsClipboardTools(windowsClipboardTextScript()) {
		res := clipRunTool(ctx, maxClipboardText, argv)
		if res.tooLarge || ctx.Err() != nil {
			return nil
		}
		if res.ok {
			return []string{string(res.out)}
		}
		if res.ran {
			return nil
		}
	}
	return nil
}

func clipboardTextsLinux(ctx context.Context) ([]string, bool) {
	var texts []string
	boardTools := linuxClipboardTools(
		ctx,
		[]string{"wl-paste", "--no-newline"},
		[]string{"xclip", "-selection", "clipboard", "-o"},
		[]string{"xsel", "--clipboard", "--output"},
	)
	t, ranBoard, ok := toolTextBounded(ctx, boardTools...)
	if ok {
		texts = append(texts, t)
	}
	primaryTools := linuxClipboardTools(
		ctx,
		[]string{"wl-paste", "--primary", "--no-newline"},
		[]string{"xclip", "-selection", "primary", "-o"},
		[]string{"xsel", "--primary", "--output"},
	)
	pt, ranPrimary, ok := toolTextBounded(ctx, primaryTools...)
	if ok {
		texts = append(texts, pt)
	}
	missingTool := len(texts) == 0 && !ranBoard && !ranPrimary && ctx.Err() == nil
	return texts, missingTool
}

// toolTextBounded runs bounded clipboard tools in order, stopping immediately on
// output overflow or cancellation. ran reports whether at least one configured
// tool existed and started.
func toolTextBounded(ctx context.Context, tools ...[]string) (text string, ran, ok bool) {
	for _, argv := range tools {
		res := clipRunTool(ctx, maxClipboardText, argv)
		ran = ran || res.ran
		if res.tooLarge || ctx.Err() != nil {
			return "", ran, false
		}
		if res.ok {
			return string(res.out), true, true
		}
	}
	return "", ran, false
}

type clipCheckResult int

const (
	clipNoMatch clipCheckResult = iota
	clipMatch
	clipMissingTool
)

func (a *attacher) clipboardCheck(ctx context.Context, text []byte) clipCheckResult {
	texts, missingTool := readClipboardTexts(ctx)
	if missingTool {
		if !a.clipUnread {
			a.clipUnread = true
			DebugLog().Debug("paste guard cannot read the clipboard: no Linux clipboard tool is installed", diag.CatKey, diag.CatAttach)
		}
		return clipMissingTool
	}
	if len(texts) == 0 {
		if !a.clipUnread {
			a.clipUnread = true
			DebugLog().Debug("paste guard cannot read the clipboard: the hash check alone applies", diag.CatKey, diag.CatAttach)
		}
		return clipNoMatch
	}
	paste := pasteWords(string(text))
	for _, t := range texts {
		if len(paste) > 0 && slices.Equal(pasteWords(t), paste) {
			return clipMatch
		}
	}
	return clipNoMatch
}

// pastedFromClipboard reports whether a paste is the text on the local
// clipboard or the primary selection, after the unquoting and trimming
// that a drop's paths get. When neither can be read, it is false: the hash
// check alone applies, and the attach says so once in its debug log.
func (a *attacher) pastedFromClipboard(ctx context.Context, text []byte) bool {
	return a.clipboardCheck(ctx, text) == clipMatch
}

// pasteWords is a paste's words, as localFiles reads them. A terminal may
// paste a line end as CR, so CR counts as a line end too.
func pasteWords(s string) []string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	return splitShellWords(strings.TrimSpace(s))
}

// clipboardNotice says that a paste of clipboard text that names files went
// in as text, and that a drag uploads a file.
func clipboardNotice(paths []string) string {
	files, what := tildePath(paths[0]), "a file"
	if len(paths) > 1 {
		files, what = fmt.Sprintf("%d files", len(paths)), "files"
	}
	return fmt.Sprintf("did not upload %s: the paste names %s, but it is the text on your clipboard, not a drag. "+
		"The paste went in as text. Try: drag the file onto the terminal window to upload it.", files, what)
}

// missingClipboardTextToolNotice says that a paste naming local files stayed as
// text because no Linux clipboard tool is installed to distinguish a paste from
// a drag.
func missingClipboardTextToolNotice(ctx context.Context, paths []string) string {
	files, pronoun := tildePath(paths[0]), "the file"
	if len(paths) > 1 {
		files, pronoun = fmt.Sprintf("%d files", len(paths)), "the files"
	}
	return fmt.Sprintf("did not upload %s: cannot tell a paste from a drag because no clipboard tool is installed. "+
		"The paste went in as text. Try: %s, or copy %s with %s cp.",
		files, missingClipboardToolHint(ctx, false), pronoun, brand.Name)
}
