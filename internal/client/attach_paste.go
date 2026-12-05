package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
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
	// When no Linux clipboard tool is installed to tell a paste from a drag,
	// keep the ambiguous path paste as text instead of uploading it.
	switch a.clipboardCheck(ctx, p.Text) {
	case clipNoMatch:
	case clipMatch:
		err := a.notify(ctx, clipboardNotice(files))
		a.sendInput(p.Raw)
		return err
	case clipMissingTool:
		err := a.notify(ctx, missingClipboardTextToolNotice(ctx, files))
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
		data, ok, err := attachReadDropped(drop.files[i], MaxImage)
		if err != nil {
			nerr := a.notify(ctx, refusalNotice(files, f, "could not be read ("+CleanLine(err.Error())+")"))
			a.sendInput(p.Raw)
			return nerr
		}
		if !ok {
			nerr := a.notify(ctx, refusalNotice(files, f, fmt.Sprintf("is larger than %d MiB", MaxImage/(1<<20))))
			a.sendInput(p.Raw)
			return nerr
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

// attachReadDropped reads an open dropped file up to limit bytes. Tests swap it
// to simulate read failures.
var attachReadDropped = readDropped

// localFiles returns the paths in t if every token is an existing local regular file.
func localFiles(t []byte) []string {
	trimmed := strings.TrimSpace(string(t))
	if trimmed == "" {
		return nil
	}
	if runtime.GOOS == "windows" && filepath.IsAbs(trimmed) {
		if st, err := os.Stat(trimmed); err == nil && st.Mode().IsRegular() {
			return []string{trimmed}
		}
	}
	toks := splitDroppedPaths(trimmed, runtime.GOOS == "windows")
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

// splitDroppedPaths splits terminal-dropped file paths on whitespace. On Unix
// it follows POSIX shell quoting and backslash escapes; on Windows backslashes
// are path separators rather than escape characters, so only single and double
// quotes group spaces.
func splitDroppedPaths(s string, windows bool) []string {
	if !windows {
		return splitShellWords(s)
	}
	var out []string
	var cur strings.Builder
	var quote byte
	inToken := false
	for i := range len(s) {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		case '"', '\'':
			quote = c
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if quote != 0 {
		return nil
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out
}

// SplitShellWords splits s on unescaped whitespace, handling backslash escapes
// and single/double quotes. It returns an error on unclosed quotes or a
// trailing unescaped backslash.
func SplitShellWords(s string) ([]string, error) {
	return api.SplitShellWords(s)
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
