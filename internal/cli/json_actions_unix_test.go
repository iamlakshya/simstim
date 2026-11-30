//go:build linux || darwin

package cli

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestG10DoctorKeysJSONRestoresTTYOnEarlyPipeClose(t *testing.T) {
	newTestHost(t)
	term := hosttest.NewTerminal(t, 90, 30)
	before, err := unix.IoctlGetTermios(int(term.TTY.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatalf("get initial termios: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = term.TTY, outW, errW
	root := Root()
	args := []string{"doctor", "keys", "--json"}
	root.SetArgs(args)
	done, stop := runInBackground(root, args)
	t.Cleanup(func() {
		stop()
		os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
	})

	term.WaitFor("\x1b[>31u\x1b[?2004h")
	sc := bufio.NewScanner(outR)
	term.Type("a")
	if !sc.Scan() {
		t.Fatalf("expected first NDJSON event, got err=%v", sc.Err())
	}
	if err := schema.Validate("doctor_key", []byte(sc.Text())); err != nil {
		t.Fatalf("first event schema: %v\n%s", err, sc.Text())
	}

	// Simulate `doctor keys --json | head -n 1`: close reader end before next key.
	_ = outR.Close()
	term.Type("b")
	if err := wait(t, done); err == nil {
		t.Fatalf("expected broken-pipe write error after reader closed, got nil")
	}
	term.WaitFor("\x1b[<u\x1b[?2004l")

	after, err := unix.IoctlGetTermios(int(term.TTY.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatalf("get restored termios: %v", err)
	}
	if after.Lflag != before.Lflag || after.Iflag != before.Iflag {
		t.Fatalf("terminal not restored after early pipe close: before=(L=%#x I=%#x) after=(L=%#x I=%#x)",
			before.Lflag, before.Iflag, after.Lflag, after.Iflag)
	}
}

func TestG10DoctorJSONReadOnlyTTYAndControllingTTYFallback(t *testing.T) {
	t.Run("O_RDONLY stdin without writable controlling tty fails with no_terminal before MakeRaw", func(t *testing.T) {
		newTestHost(t)
		term := hosttest.NewTerminal(t, 90, 30)
		roTTY, err := os.OpenFile(term.TTY.Name(), os.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open O_RDONLY pty: %v", err)
		}
		defer roTTY.Close()
		before, err := unix.IoctlGetTermios(int(term.TTY.Fd()), ioctlGetTermios)
		if err != nil {
			t.Fatalf("get initial termios: %v", err)
		}

		oldIn, oldTTYPath := os.Stdin, controllingTTYPath
		os.Stdin = roTTY
		controllingTTYPath = filepath.Join(t.TempDir(), "missing-tty")
		t.Cleanup(func() {
			os.Stdin = oldIn
			controllingTTYPath = oldTTYPath
		})

		for _, sub := range []string{"terminal", "keys"} {
			out, errOut, code := mainRun(t, "doctor", sub, "--json")
			if code != 2 || out != "" {
				t.Fatalf("doctor %s --json (O_RDONLY, no /dev/tty): exit=%d stdout=%q stderr=%q", sub, code, out, errOut)
			}
			if err := schema.Validate("error", []byte(errOut)); err != nil {
				t.Fatalf("doctor %s error schema: %v\n%s", sub, err, errOut)
			}
			if !strings.Contains(errOut, `"code":"no_terminal"`) {
				t.Errorf("doctor %s error = %s, want no_terminal", sub, errOut)
			}
			after, err := unix.IoctlGetTermios(int(term.TTY.Fd()), ioctlGetTermios)
			if err != nil {
				t.Fatal(err)
			}
			if after.Lflag != before.Lflag || after.Iflag != before.Iflag {
				t.Fatalf("doctor %s modified terminal mode before failing with no_terminal", sub)
			}
		}
	})

	t.Run("O_RDONLY stdin uses writable controlling tty when redirected", func(t *testing.T) {
		newTestHost(t)
		t.Setenv("COLORTERM", "truecolor")
		t.Setenv("TERM", "xterm-256color")
		term := hosttest.NewTerminal(t, 90, 30)
		roTTY, err := os.OpenFile(term.TTY.Name(), os.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open O_RDONLY pty: %v", err)
		}
		defer roTTY.Close()
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}

		oldIn, oldOut, oldErr, oldTTYPath := os.Stdin, os.Stdout, os.Stderr, controllingTTYPath
		os.Stdin, os.Stdout, os.Stderr = roTTY, outW, errW
		controllingTTYPath = term.TTY.Name()
		root := Root()
		args := []string{"doctor", "terminal", "--json"}
		root.SetArgs(args)
		done, stop := runInBackground(root, args)
		t.Cleanup(func() {
			stop()
			os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
			controllingTTYPath = oldTTYPath
			_ = outR.Close()
			_ = outW.Close()
			_ = errR.Close()
			_ = errW.Close()
		})

		term.WaitFor("\x1b[c")
		term.Type("\x1bP>|ROTerm 2.0\x1b\\\x1b[?62;22c")
		if err := wait(t, done); err != nil {
			t.Fatal(err)
		}
		_ = outW.Close()
		_ = errW.Close()
		stdoutBytes, _ := io.ReadAll(outR)
		stderrBytes, _ := io.ReadAll(errR)
		if len(stderrBytes) != 0 {
			t.Errorf("stderr = %q, want empty", stderrBytes)
		}
		if err := schema.ValidateCLIOutput("doctor_terminal", stdoutBytes); err != nil {
			t.Fatalf("doctor terminal --json schema: %v\n%s", err, stdoutBytes)
		}
		var rep schema.DoctorTerminalResult
		if err := json.Unmarshal(stdoutBytes, &rep); err != nil || rep.Terminal != "ROTerm 2.0" {
			t.Fatalf("decoded = %+v err=%v", rep, err)
		}
	})
}
