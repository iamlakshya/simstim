package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/client"
)

// TestNoDirectStdioInCLI enforces the API 7 IOStreams seam (decision 0066):
// non-test files in internal/cli must not touch os.Stdin, os.Stdout, os.Stderr,
// fmt.Print*, or bare printJSON outside iostreams.go.
func TestNoDirectStdioInCLI(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") || p == "iostreams.go" {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range directStdioUses(fset, f, p) {
			t.Error(problem)
		}
		seen++
	}
	if seen < 30 {
		t.Fatalf("checked only %d files", seen)
	}
}

func TestNoDirectStdioInCLICatchesViolations(t *testing.T) {
	src := `package cli

import (
	"fmt"
	"io"
	"os"
)

func bad1() { _ = os.Stdin }
func bad2() { _ = os.Stdout }
func bad3() { _ = os.Stderr }
func bad4() { fmt.Print("x") }
func bad5() { fmt.Printf("x") }
func bad6() { fmt.Println("x") }
func bad7() { _ = printJSON(nil) }
func ok1(w io.Writer, r report) {
	_, _ = fmt.Fprintf(w, "ok")
	_, _ = fmt.Fprintln(w, "ok")
	_ = r.printJSON(w)
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(directStdioUses(fset, f, "sample.go"), "\n")
	for _, want := range []string{
		"sample.go:9:",
		"sample.go:10:",
		"sample.go:11:",
		"sample.go:12:",
		"sample.go:13:",
		"sample.go:14:",
		"sample.go:15:",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected violation at %s in:\n%s", want, got)
		}
	}
	for _, line := range []string{"sample.go:17:", "sample.go:18:", "sample.go:19:"} {
		if strings.Contains(got, line) {
			t.Errorf("unexpected violation at %s:\n%s", line, got)
		}
	}
}

func directStdioUses(fset *token.FileSet, f *ast.File, filename string) []string {
	var problems []string
	bad := func(n ast.Node, msg string) {
		problems = append(problems, fset.Position(n.Pos()).String()+": "+msg)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "os" {
				switch x.Sel.Name {
				case "Stdin", "Stdout", "Stderr":
					bad(x, "direct os."+x.Sel.Name+" outside iostreams.go; use IOStreams via ioOf(cmd)")
				}
			}
		case *ast.CallExpr:
			switch fn := x.Fun.(type) {
			case *ast.SelectorExpr:
				if id, ok := fn.X.(*ast.Ident); ok && id.Name == "fmt" {
					switch fn.Sel.Name {
					case "Print", "Printf", "Println":
						bad(x, "direct fmt."+fn.Sel.Name+" outside iostreams.go; write to ioOf(cmd).Out or .ErrOut")
					}
				}
			case *ast.Ident:
				if fn.Name == "printJSON" && filename != "output.go" {
					bad(x, "bare printJSON call; use printJSONCmd(cmd, v) or writeJSON(w, v)")
				}
			}
		}
		return true
	})
	return problems
}

func TestMainWithIOCapturesOutputWithoutProcessStdio(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "")

	t.Run("version text", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := MainWithIO([]string{"version"}, &IOStreams{Out: &out, ErrOut: &errOut})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), "protocol") {
			t.Fatalf("stdout = %q, want version line", out.String())
		}
		if errOut.Len() != 0 {
			t.Fatalf("unexpected stderr = %q", errOut.String())
		}
	})

	t.Run("version json", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := MainWithIO([]string{"version", "--json"}, &IOStreams{
			In:     strings.NewReader(""),
			Out:    &out,
			ErrOut: &errOut,
		})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, errOut.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid json %q: %v", out.String(), err)
		}
		if doc["v"] != float64(1) {
			t.Fatalf("v = %v, want 1", doc["v"])
		}
	})

	t.Run("config path", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := MainWithIO([]string{"config", "path"}, &IOStreams{Out: &out, ErrOut: &errOut})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), cfg) {
			t.Fatalf("stdout = %q, want config dir %q", out.String(), cfg)
		}
	})

	t.Run("unknown command writes error to injected stderr", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := MainWithIO([]string{"not-a-real-subcommand", "--json"}, &IOStreams{Out: &out, ErrOut: &errOut})
		if code == 0 {
			t.Fatalf("exit code = 0, want non-zero")
		}
		if out.Len() != 0 {
			t.Fatalf("stdout = %q, want empty on error", out.String())
		}
		var errDoc map[string]any
		if err := json.Unmarshal(errOut.Bytes(), &errDoc); err != nil {
			t.Fatalf("stderr = %q, want JSON error line: %v", errOut.String(), err)
		}
		if errDoc["v"] != float64(1) || errDoc["error"] == nil {
			t.Fatalf("unexpected error JSON: %v", errDoc)
		}
	})

	t.Run("help topic writes to injected stdout", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := MainWithIO([]string{"help", "exit-codes"}, &IOStreams{Out: &out, ErrOut: &errOut})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), "Exit") && !strings.Contains(out.String(), "exit") {
			t.Fatalf("stdout = %q, want exit-codes help", out.String())
		}
	})
}

func TestRootWithIOPropagatesStreamsAndRunsConcurrently(t *testing.T) {
	t.Run("propagates client streams via Execute without ExecuteContext", func(t *testing.T) {
		in := strings.NewReader("payload")
		var out, errOut bytes.Buffer
		ios := &IOStreams{In: in, Out: &out, ErrOut: &errOut}
		root := RootWithIO(ios)

		var got client.Streams
		probe := &cobra.Command{
			Use: "probe-streams-test",
			RunE: func(cmd *cobra.Command, _ []string) error {
				got = client.StreamsFrom(cmd.Context())
				if err := outPrintln(cmd, "out-ok"); err != nil {
					return err
				}
				errPrintln(cmd, "err-ok")
				return nil
			},
		}
		root.AddCommand(probe)
		attachIO(root, ios)
		root.SetArgs([]string{"probe-streams-test"})
		if err := root.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if got.In != in || got.Out != &out || got.Err != &errOut {
			t.Fatalf("client.StreamsFrom did not match injected IOStreams: %+v", got)
		}
		if strings.TrimSpace(out.String()) != "out-ok" {
			t.Fatalf("out = %q, want out-ok", out.String())
		}
		if strings.TrimSpace(errOut.String()) != "err-ok" {
			t.Fatalf("errOut = %q, want err-ok", errOut.String())
		}
	})

	t.Run("Root with SetOut and SetErr propagates ioFrom and client streams", func(t *testing.T) {
		in := strings.NewReader("stdin-data")
		var out, errOut bytes.Buffer
		root := Root()
		var gotIO *IOStreams
		var gotClient client.Streams
		probe := &cobra.Command{
			Use: "probe-root-setout-test",
			RunE: func(cmd *cobra.Command, _ []string) error {
				gotIO = ioFrom(cmd.Context())
				gotClient = client.StreamsFrom(cmd.Context())
				return nil
			},
		}
		root.AddCommand(probe)
		attachIO(root, nil)
		root.SetIn(in)
		root.SetOut(&out)
		root.SetErr(&errOut)
		root.SetArgs([]string{"probe-root-setout-test"})
		if err := root.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if gotIO == nil || gotIO.In != in || gotIO.Out != &out || gotIO.ErrOut != &errOut {
			t.Fatalf("ioFrom(ctx) = %+v, want injected SetIn/SetOut/SetErr streams", gotIO)
		}
		if gotClient.In != in || gotClient.Out != &out || gotClient.Err != &errOut {
			t.Fatalf("client.StreamsFrom(ctx) = %+v, want injected SetIn/SetOut/SetErr streams", gotClient)
		}
	})

	t.Run("RootWithIO respects subsequent SetErr override consistently", func(t *testing.T) {
		var out, origErr, overrideErr bytes.Buffer
		ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &origErr, Width: 120, Height: 40}
		root := RootWithIO(ios)
		var gotOf, gotCtx *IOStreams
		var gotClient client.Streams
		probe := &cobra.Command{
			Use: "probe-override-test",
			RunE: func(cmd *cobra.Command, _ []string) error {
				gotOf = ioOf(cmd)
				gotCtx = ioFrom(cmd.Context())
				gotClient = client.StreamsFrom(cmd.Context())
				return nil
			},
		}
		root.AddCommand(probe)
		attachIO(root, ios)
		root.SetErr(&overrideErr)
		root.SetArgs([]string{"probe-override-test"})
		if err := root.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if gotOf.ErrOut != &overrideErr || gotCtx.ErrOut != &overrideErr || gotClient.Err != &overrideErr {
			t.Fatalf("SetErr override not honoured consistently: ioOf=%p ioFrom=%p client=%p want=%p",
				gotOf.ErrOut, gotCtx.ErrOut, gotClient.Err, &overrideErr)
		}
		if w, h := gotOf.Size(); w != 120 || h != 40 {
			t.Fatalf("Size() = %dx%d, want preserved 120x40", w, h)
		}
	})

	t.Run("concurrent RootWithIO runs stay isolated", func(t *testing.T) {
		const workers = 6
		var wg sync.WaitGroup
		errs := make(chan string, workers)
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				var out, errOut bytes.Buffer
				root := RootWithIO(&IOStreams{Out: &out, ErrOut: &errOut})
				if idx%2 == 0 {
					root.SetArgs([]string{"version", "--json"})
				} else {
					root.SetArgs([]string{"agents", "ls", "--json"})
				}
				if err := root.Execute(); err != nil {
					errs <- err.Error()
					return
				}
				if errOut.Len() != 0 {
					errs <- "unexpected stderr: " + errOut.String()
					return
				}
				var parsed any
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					errs <- "invalid json: " + err.Error() + " body=" + out.String()
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for msg := range errs {
			t.Error(msg)
		}
	})
}

func TestIOStreamsOverrides(t *testing.T) {
	tr := true
	fl := false

	ios := &IOStreams{
		In:     strings.NewReader(""),
		Out:    &bytes.Buffer{},
		ErrOut: &bytes.Buffer{},
		InTTY:  &tr,
		OutTTY: &tr,
		ErrTTY: &fl,
		Width:  132,
		Height: 40,
	}
	if !ios.IsInTTY() || !ios.IsOutTTY() || ios.IsErrTTY() {
		t.Fatalf("unexpected TTY flags: in=%v out=%v err=%v", ios.IsInTTY(), ios.IsOutTTY(), ios.IsErrTTY())
	}
	if !ios.IsTerminal() {
		t.Fatal("IsTerminal() = false, want true")
	}
	if ios.AllTerminals() {
		t.Fatal("AllTerminals() = true, want false")
	}
	if ios.InFile() != nil || ios.OutFile() != nil || ios.ErrFile() != nil {
		t.Fatal("non-file streams returned non-nil *os.File")
	}
	w, h := ios.Size()
	if w != 132 || h != 40 {
		t.Fatalf("Size() = %dx%d, want 132x40", w, h)
	}
	if w0, h0 := (&IOStreams{}).Size(); w0 != 80 || h0 != 24 {
		t.Fatalf("default Size() = %dx%d, want 80x24", w0, h0)
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	if ios.ColorEnabled() {
		t.Fatal("ColorEnabled() = true with ErrTTY=false, want false")
	}
	if ios.ClientStreams().Interactive {
		t.Fatal("ClientStreams().Interactive = true with ErrTTY=false, want false")
	}
	ios.ErrTTY = &tr
	if !ios.ColorEnabled() {
		t.Fatal("ColorEnabled() = false with ErrTTY=true, want true")
	}
	if !ios.ClientStreams().Interactive {
		t.Fatal("ClientStreams().Interactive = false with InTTY=true and ErrTTY=true, want true")
	}
	t.Setenv("NO_COLOR", "1")
	if ios.ColorEnabled() {
		t.Fatal("ColorEnabled() = true with NO_COLOR=1, want false")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if ios.ColorEnabled() {
		t.Fatal("ColorEnabled() = true with TERM=dumb, want false")
	}
	t.Setenv("TERM", "xterm-256color")
	ios.NoColor = true
	if ios.ColorEnabled() {
		t.Fatal("ColorEnabled() = true with ios.NoColor=true, want false")
	}
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestApplyNoColorScopedToInvocationAndOutHelpersReturnErrors(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	tty := true
	var out, errOut bytes.Buffer
	ios := &IOStreams{Out: &out, ErrOut: &errOut, ErrTTY: &tty}
	root := RootWithIO(ios)
	var gotColorOf, gotColorCtx bool
	probe := &cobra.Command{
		Use: "probe-nocolor",
		RunE: func(cmd *cobra.Command, _ []string) error {
			gotColorOf = ioOf(cmd).ColorEnabled()
			gotColorCtx = ioFrom(cmd.Context()).ColorEnabled()
			return nil
		},
	}
	root.AddCommand(probe)
	attachIO(root, ios)
	root.SetArgs([]string{"--no-color", "probe-nocolor"})
	if err := root.Execute(); err != nil {
		t.Fatalf("Execute(--no-color probe-nocolor): %v", err)
	}
	if gotColorOf || gotColorCtx {
		t.Fatalf("ColorEnabled with --no-color = (ioOf=%v, ioFrom=%v), want (false, false)", gotColorOf, gotColorCtx)
	}
	if env := os.Getenv("NO_COLOR"); env != "" {
		t.Fatalf("--no-color mutated process NO_COLOR to %q", env)
	}
	if !ios.ColorEnabled() {
		t.Fatal("caller's IOStreams unexpectedly mutated by --no-color run")
	}

	// outPrintf and outPrintln propagate stdout write errors.
	errOut.Reset()
	code := MainWithIO([]string{"version"}, &IOStreams{
		Out:    failingWriter{err: io.ErrShortWrite},
		ErrOut: &errOut,
	})
	if code == 0 {
		t.Fatalf("version with failing stdout exited 0; stderr=%q", errOut.String())
	}
	if !strings.Contains(errOut.String(), "write output") {
		t.Fatalf("expected write output error on stderr, got: %q", errOut.String())
	}

	errOut.Reset()
	code = MainWithIO([]string{"config", "path"}, &IOStreams{
		Out:    failingWriter{err: errors.New("disk full")},
		ErrOut: &errOut,
	})
	if code == 0 || !strings.Contains(errOut.String(), "disk full") {
		t.Fatalf("config path with failing stdout = exit %d, stderr=%q", code, errOut.String())
	}
}
