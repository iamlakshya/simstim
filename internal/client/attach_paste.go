package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/keys"
)

// sendUpload uploads a file and pastes its remote path into the session. A
// notice names the file and its size.
func (a *attacher) sendUpload(ctx context.Context, name string, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	path, err := a.conn.Upload(ctx, a.o.Session, name, data)
	if err != nil {
		return a.notify(ctx, "upload failed: "+CleanLine(err.Error()))
	}
	if err := a.notify(ctx, uploadNotice([]string{name}, []int{len(data)})); err != nil {
		return err
	}
	a.pasteText([]byte(ShellWord(path) + " "))
	return nil
}

// pasteText sends text the way a paste would arrive.
func (a *attacher) pasteText(t []byte) {
	if a.tracker.M.Private[2004] {
		t = append(append([]byte("\x1b[200~"), t...), []byte("\x1b[201~")...)
	}
	a.sendInput(t)
}

// paste forwards a bracketed paste. When it is only local file paths (a file
// dropped on the terminal), the files are uploaded and the paths rewritten,
// with one notice that names each file. If the paste guard refuses a file,
// nothing is uploaded, and the paste goes to the session as the terminal
// sent it.
func (a *attacher) paste(ctx context.Context, p keys.Piece) (retErr error) {
	files := localFiles(p.Text)
	if len(files) == 0 {
		a.sendInput(p.Raw)
		return nil
	}
	// A paste of the clipboard's text is not a drag, whatever wrote it.
	if a.pastedFromClipboard(ctx, p.Text) {
		err := a.notify(ctx, clipboardNotice(files))
		a.sendInput(p.Raw)
		return err
	}
	drop, msg := a.guard.check(ctx, p.Text, files)
	if msg != "" {
		err := a.notify(ctx, msg)
		a.sendInput(p.Raw)
		return err
	}
	defer drop.close()
	if dropRead != nil {
		dropRead()
	}
	payloads := make([][]byte, len(files))
	for i, f := range files {
		// Read through the file that the guard checked, not the path again.
		data, ok, err := readDropped(drop.files[i], MaxImage)
		if err != nil || !ok {
			a.sendInput(p.Raw)
			return nil
		}
		if !pasteTypeAllowed(a.walled, a.o.Settings.Sandbox.Paste, data) {
			err := a.notify(ctx, pasteTypeNotice(files, f))
			a.sendInput(p.Raw)
			return err
		}
		payloads[i] = data
	}
	var remote, names []string
	var sizes []int
	// The notice names each file that went up, even when a later one fails.
	defer func() {
		if len(names) > 0 {
			if err := a.notify(ctx, uploadNotice(names, sizes)); err != nil && retErr == nil {
				retErr = err
			}
		}
	}()
	for i, f := range files {
		data := payloads[i]
		uctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		path, err := a.conn.Upload(uctx, a.o.Session, filepath.Base(f), data)
		cancel()
		if err != nil {
			nerr := a.notify(ctx, "upload failed: "+CleanLine(err.Error()))
			a.sendInput(p.Raw)
			return nerr
		}
		names, sizes = append(names, tildePath(f)), append(sizes, len(data))
		remote = append(remote, ShellWord(path))
	}
	a.pasteText([]byte(strings.Join(remote, " ") + " "))
	return nil
}

// dropRead, when set, runs after the guard opened the files of a drop and
// before the client reads them. Tests use it to change the path just there.
var dropRead func()

// localFiles returns the paths in t if every token is an existing local regular file.
func localFiles(t []byte) []string {
	toks := splitShellWords(strings.TrimSpace(string(t)))
	if len(toks) == 0 || len(toks) > 20 {
		return nil
	}
	for _, s := range toks {
		if !filepath.IsAbs(s) {
			return nil
		}
		st, err := os.Stat(s)
		if err != nil || !st.Mode().IsRegular() {
			return nil
		}
	}
	return toks
}

// SplitShellWords splits s on unescaped whitespace, handling backslash escapes
// and single/double quotes. It returns an error on unclosed quotes or a
// trailing unescaped backslash.
func SplitShellWords(s string) ([]string, error) {
	var out []string
	var cur bytes.Buffer
	var quote rune
	esc, have := false, false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc, have = false, true
		case r == '\\' && quote != '\'':
			esc = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, have = r, true
		case r == ' ' || r == '\n' || r == '\t' || r == '\r':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if esc {
		return nil, errors.New("trailing backslash escape")
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote", quote)
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}

// splitShellWords splits on unescaped spaces, handling backslash escapes and quotes,
// the way terminals quote dropped paths.
func splitShellWords(s string) []string {
	words, err := SplitShellWords(s)
	if err != nil {
		return nil
	}
	return words
}
