package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/client"
)

// IOStreams holds the standard input, output and error streams for one CLI
// invocation, together with optional terminal and size overrides for tests and
// embedding (decision 0066, api-architecture 5.7).
type IOStreams struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer

	// Optional terminal overrides. When nil, the corresponding Is*TTY check
	// inspects whether the underlying stream is a terminal *os.File.
	InTTY  *bool
	OutTTY *bool
	ErrTTY *bool

	// Optional terminal size overrides. When both are > 0, Size returns them
	// instead of querying term.GetSize.
	Width  int
	Height int

	// NoColor disables ANSI colour for this CLI invocation without mutating the
	// process-wide NO_COLOR environment variable.
	NoColor bool
}

type ioStreamsKey struct{}

// SystemIOStreams returns an IOStreams backed by the process's standard
// streams. It is the sole production site in internal/cli that reads
// os.Stdin, os.Stdout and os.Stderr.
func SystemIOStreams() *IOStreams {
	return &IOStreams{
		In:     os.Stdin,
		Out:    os.Stdout,
		ErrOut: os.Stderr,
	}
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

func (s *IOStreams) normalized() *IOStreams {
	if s == nil {
		return SystemIOStreams()
	}
	out := *s
	if out.In == nil {
		out.In = eofReader{}
	}
	if out.Out == nil {
		out.Out = io.Discard
	}
	if out.ErrOut == nil {
		out.ErrOut = io.Discard
	}
	return &out
}

// IsInTTY reports whether s.In is an interactive terminal.
func (s *IOStreams) IsInTTY() bool {
	if s == nil {
		return false
	}
	if s.InTTY != nil {
		return *s.InTTY
	}
	f, ok := s.In.(*os.File)
	return ok && isTerminal(f)
}

// IsOutTTY reports whether s.Out is an interactive terminal.
func (s *IOStreams) IsOutTTY() bool {
	if s == nil {
		return false
	}
	if s.OutTTY != nil {
		return *s.OutTTY
	}
	f, ok := s.Out.(*os.File)
	return ok && isTerminal(f)
}

// IsErrTTY reports whether s.ErrOut is an interactive terminal.
func (s *IOStreams) IsErrTTY() bool {
	if s == nil {
		return false
	}
	if s.ErrTTY != nil {
		return *s.ErrTTY
	}
	f, ok := s.ErrOut.(*os.File)
	return ok && isTerminal(f)
}

// IsTerminal reports whether both stdin and stdout are interactive terminals.
func (s *IOStreams) IsTerminal() bool { return s.IsInTTY() && s.IsOutTTY() }

// AllTerminals reports whether stdin, stdout and stderr are all interactive terminals.
func (s *IOStreams) AllTerminals() bool { return s.IsInTTY() && s.IsOutTTY() && s.IsErrTTY() }

// InFile returns s.In as an *os.File when it is one, or nil.
func (s *IOStreams) InFile() *os.File {
	if s == nil {
		return nil
	}
	f, _ := s.In.(*os.File)
	return f
}

// OutFile returns s.Out as an *os.File when it is one, or nil.
func (s *IOStreams) OutFile() *os.File {
	if s == nil {
		return nil
	}
	f, _ := s.Out.(*os.File)
	return f
}

// ErrFile returns s.ErrOut as an *os.File when it is one, or nil.
func (s *IOStreams) ErrFile() *os.File {
	if s == nil {
		return nil
	}
	f, _ := s.ErrOut.(*os.File)
	return f
}

// Size returns the terminal width and height, falling back to 80x24.
func (s *IOStreams) Size() (int, int) {
	if s != nil && s.Width > 0 && s.Height > 0 {
		return s.Width, s.Height
	}
	if f := s.OutFile(); f != nil {
		if c, r, err := term.GetSize(int(f.Fd())); err == nil && c > 0 && r > 0 {
			return c, r
		}
	}
	return 80, 24
}

// ColorEnabled reports whether stderr should use ANSI colour (NoColor is
// false, NO_COLOR is unset, TERM is not "dumb", and stderr is a terminal).
func (s *IOStreams) ColorEnabled() bool {
	if s != nil && s.NoColor {
		return false
	}
	return os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && s.IsErrTTY()
}

// ColorOutEnabled reports whether stdout should use ANSI colour (NoColor is
// false, NO_COLOR is unset, TERM is not "dumb", and stdout is a terminal).
func (s *IOStreams) ColorOutEnabled() bool {
	if s != nil && s.NoColor {
		return false
	}
	return os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && s.IsOutTTY()
}

// ClientStreams converts s into the client.Streams used for local subprocesses.
func (s *IOStreams) ClientStreams() client.Streams {
	st := s.normalized()
	return client.Streams{
		In:          st.In,
		Out:         st.Out,
		Err:         st.ErrOut,
		Interactive: st.IsInTTY() && st.IsErrTTY(),
	}
}

func withIO(ctx context.Context, ios *IOStreams) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if ios == nil {
		return ctx
	}
	norm := ios.normalized()
	ctx = context.WithValue(ctx, ioStreamsKey{}, norm)
	return client.WithStreams(ctx, norm.ClientStreams())
}

func ioFromContext(ctx context.Context) *IOStreams {
	if ctx == nil {
		return nil
	}
	ios, _ := ctx.Value(ioStreamsKey{}).(*IOStreams)
	return ios
}

func ioFrom(ctx context.Context) *IOStreams {
	if ios := ioFromContext(ctx); ios != nil {
		return ios
	}
	return SystemIOStreams()
}

type boundOutWriter struct {
	io.Writer
	ios *IOStreams
}

// ioOf returns the active IOStreams for cmd. When RootWithIO or MainWithIO
// attached an explicit IOStreams via attachIO, that value wins (while still
// honouring subsequent Cobra SetIn/SetOut/SetErr overrides); otherwise Cobra's
// dynamic InOrStdin/OutOrStdout/ErrOrStderr streams are wrapped so both
// cmd.SetOut/SetErr and legacy tests that swap os.Std* continue to work.
func ioOf(cmd *cobra.Command) *IOStreams {
	if cmd != nil {
		noColor := boolFlag(cmd, "no-color")
		if bw, ok := cmd.OutOrStdout().(*boundOutWriter); ok && bw.ios != nil {
			cp := *bw.ios
			cp.In = cmd.InOrStdin()
			cp.ErrOut = cmd.ErrOrStderr()
			if noColor {
				cp.NoColor = true
			}
			return &cp
		}
		return &IOStreams{
			In:      cmd.InOrStdin(),
			Out:     cmd.OutOrStdout(),
			ErrOut:  cmd.ErrOrStderr(),
			NoColor: noColor,
		}
	}
	return SystemIOStreams()
}

func attachIO(root *cobra.Command, ios *IOStreams) {
	if ios != nil {
		norm := ios.normalized()
		root.SetIn(norm.In)
		root.SetOut(&boundOutWriter{Writer: norm.Out, ios: norm})
		root.SetErr(norm.ErrOut)
	}
	ensureCtx := func(cmd *cobra.Command) {
		if ioFromContext(cmd.Context()) == nil {
			cmd.SetContext(withIO(cmd.Context(), ioOf(cmd)))
		}
	}
	if origPre := root.PersistentPreRunE; origPre != nil {
		root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
			ensureCtx(cmd)
			return origPre(cmd, args)
		}
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if orig := c.RunE; orig != nil {
			c.RunE = func(cmd *cobra.Command, args []string) error {
				ensureCtx(cmd)
				return orig(cmd, args)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func outPrintf(cmd *cobra.Command, format string, a ...any) error {
	if _, err := fmt.Fprintf(ioOf(cmd).Out, format, a...); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func outPrintln(cmd *cobra.Command, a ...any) error {
	if _, err := fmt.Fprintln(ioOf(cmd).Out, a...); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func errPrintf(cmd *cobra.Command, format string, a ...any) {
	_, _ = fmt.Fprintf(ioOf(cmd).ErrOut, format, a...)
}

func errPrintln(cmd *cobra.Command, a ...any) {
	_, _ = fmt.Fprintln(ioOf(cmd).ErrOut, a...)
}
