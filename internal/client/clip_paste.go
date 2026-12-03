package client

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.design/x/clipboard"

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
	if texts, ok := clipboardTextsFromTestFiles(ctx); ok {
		return texts
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	switch clipGOOS() {
	case "darwin":
		if texts, handled := clipboardTextsDarwin(ctx); handled {
			return texts
		}
	case "linux":
		return clipboardTextsLinux(ctx)
	}
	if b, ok := readLibraryClipboard(ctx, maxClipboardText, func(rctx context.Context) ([]byte, error) {
		return clipReadLib(rctx, clipboard.FmtText)
	}); ok {
		return []string{string(b)}
	}
	return nil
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

func clipboardTextsDarwin(ctx context.Context) ([]string, bool) {
	res := clipRunTool(ctx, maxClipboardText, []string{"pbpaste"})
	if res.tooLarge || ctx.Err() != nil {
		return nil, true
	}
	if res.ok {
		return []string{string(res.out)}, true
	}
	return nil, res.ran
}

func clipboardTextsLinux(ctx context.Context) []string {
	var texts []string
	boardTools := linuxClipboardTools(
		ctx,
		[]string{"wl-paste", "--no-newline"},
		[]string{"xclip", "-selection", "clipboard", "-o"},
		[]string{"xsel", "--clipboard", "--output"},
	)
	if t, ok := readLinuxSelectionText(ctx, boardTools); ok {
		texts = append(texts, t)
	}
	primaryTools := linuxClipboardTools(
		ctx,
		[]string{"wl-paste", "--primary", "--no-newline"},
		[]string{"xclip", "-selection", "primary", "-o"},
		[]string{"xsel", "--primary", "--output"},
	)
	if t, ok := readLinuxSelectionText(ctx, primaryTools, clipboard.FromPrimary()); ok {
		texts = append(texts, t)
	}
	return texts
}

func readLinuxSelectionText(ctx context.Context, tools [][]string, opts ...clipboard.Option) (string, bool) {
	if t, handled, ok := toolTextBounded(ctx, tools...); ok {
		return t, true
	} else if handled || ctx.Err() != nil {
		return "", false
	}
	b, ok := readLibraryClipboard(ctx, maxClipboardText, func(rctx context.Context) ([]byte, error) {
		return clipReadLib(rctx, clipboard.FmtText, opts...)
	})
	if !ok {
		return "", false
	}
	return string(b), true
}

// toolTextBounded runs bounded clipboard tools in order. handled is true when
// at least one tool existed and ran (including overflow or ctx cancellation),
// preventing a fallthrough to unbounded library reads.
func toolTextBounded(ctx context.Context, tools ...[]string) (text string, handled, ok bool) {
	for _, argv := range tools {
		res := clipRunTool(ctx, maxClipboardText, argv)
		if res.tooLarge || ctx.Err() != nil {
			return "", true, false
		}
		if res.ok {
			return string(res.out), true, true
		}
		handled = handled || res.ran
	}
	return "", handled, false
}

// pastedFromClipboard reports whether a paste is the text on the local
// clipboard or the primary selection, after the unquoting and trimming
// that a drop's paths get. When neither can be read, it is false: the hash
// check alone applies, and the attach says so once in its debug log.
func (a *attacher) pastedFromClipboard(ctx context.Context, text []byte) bool {
	texts := clipboardTexts(ctx)
	if len(texts) == 0 {
		if !a.clipUnread {
			a.clipUnread = true
			DebugLog().Debug("paste guard cannot read the clipboard: the hash check alone applies", diag.CatKey, diag.CatAttach)
		}
		return false
	}
	paste := pasteWords(string(text))
	for _, t := range texts {
		if len(paste) > 0 && slices.Equal(pasteWords(t), paste) {
			return true
		}
	}
	return false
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
