package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Machine output and the streams (docs/contributing/cli-spec.md 7). Data
// goes to stdout, and everything else to stderr: messages, confirmations,
// progress, warnings, prompts and errors. With --json, stdout gets one JSON
// value, and stderr gets only JSON lines.

// jsonVersion is the value of "v" in every top-level object.
const jsonVersion = schema.Version

// addJSON gives cmd the flag --json.
func addJSON(cmd *cobra.Command, p *bool) {
	cmd.Flags().BoolVar(p, "json", false, "print JSON for scripts, and ask nothing (see docs/how-to/scripting.md)")
	markSharedFlag(cmd.Flags().Lookup("json"))
}

// jsonOn reports whether cmd prints JSON.
func jsonOn(cmd *cobra.Command) bool { return boolFlag(cmd, "json") }

// addRootFlags gives every command --no-input and --no-color.
func addRootFlags(root *cobra.Command) {
	f := root.PersistentFlags()
	f.Bool("no-input", false, "ask nothing: a question that needs an answer fails with exit code 4, and names the flag that answers it ("+noInputEnv+"=1 does the same)")
	f.Bool("no-color", false, "print no colour (NO_COLOR does the same)")
	markSharedFlag(f.Lookup("no-input"))
	markSharedFlag(f.Lookup("no-color"))
}

// applyNoColor records --no-color on this invocation's IOStreams without
// mutating process-wide environment variables.
func applyNoColor(cmd *cobra.Command) {
	if cmd == nil || !boolFlag(cmd, "no-color") {
		return
	}
	ios := *ioOf(cmd)
	ios.NoColor = true
	cmd.SetContext(withIO(cmd.Context(), &ios))
}

// errWriter wraps an io.Writer and remembers the first write error so
// multi-line stdout printers can propagate write failures cleanly.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = fmt.Errorf("write output: %w", err)
		return n, e.err
	}
	return n, nil
}

// say prints a message on stderr: a confirmation, a note or progress. With
// --json it prints nothing, as stderr then gets only JSON lines.
func say(cmd *cobra.Command, format string, a ...any) {
	if cmd != nil && jsonOn(cmd) {
		return
	}
	fmt.Fprintf(ioOf(cmd).ErrOut, format, a...)
}

// note prints a note that a script may need, such as a step that the
// command skipped, on stderr: one line, or with --json one JSON line, as a
// warning with code.
func note(cmd *cobra.Command, code, msg string) {
	errOut := ioOf(cmd).ErrOut
	msg = shownNote(msg)
	if cmd != nil && jsonOn(cmd) {
		line, _ := json.Marshal(schema.WarningLine{
			V:       jsonVersion,
			Warning: schema.Warning{Code: code, Message: msg},
		})
		fmt.Fprintf(errOut, "%s\n", jsonSafe(line))
		return
	}
	fmt.Fprintln(errOut, msg)
}

// stderrFor is stderr for messages that a part of the client writes by
// itself, such as the debug file's warning: stderr as it is, or with JSON
// a writer that turns each message into one warning line with code.
func stderrFor(cmd *cobra.Command, asJSON bool, code string) io.Writer {
	return stderrForIO(ioOf(cmd).ErrOut, asJSON, code)
}

func stderrForIO(errOut io.Writer, asJSON bool, code string) io.Writer {
	if !asJSON {
		return errOut
	}
	return jsonWarnings{w: errOut, code: code}
}

// jsonWarnings writes each message it gets as one JSON warning line.
type jsonWarnings struct {
	w    io.Writer
	code string
}

func (j jsonWarnings) Write(b []byte) (int, error) {
	msg := strings.Join(strings.Fields(string(b)), " ")
	line, _ := json.Marshal(schema.WarningLine{
		V:       jsonVersion,
		Warning: schema.Warning{Code: j.code, Message: msg},
	})
	if _, err := fmt.Fprintf(j.w, "%s\n", jsonSafe(line)); err != nil {
		return 0, fmt.Errorf("write a warning: %w", err)
	}
	return len(b), nil
}

// printJSONCmd prints v as versioned JSON to cmd's stdout stream.
func printJSONCmd(cmd *cobra.Command, v any) error {
	return writeJSON(ioOf(cmd).Out, v)
}

// printJSON writes v as versioned JSON to the default stdout stream.
func printJSON(v any) error {
	return writeJSON(SystemIOStreams().Out, v)
}

// writeJSON prints v on w for scripts: one value, indented by two spaces, with
// one newline at its end. A top-level object, and each object of a top-level
// array, gets "v": 1 (cli-spec 7.2).
func writeJSON(w io.Writer, v any) error {
	b, err := versioned(v)
	if err != nil {
		return err
	}
	if _, err := w.Write(jsonSafe(b)); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}
	return nil
}

// versioned is v as printJSON prints it.
func versioned(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("write JSON: %w", err)
	}
	raw = bytes.TrimSpace(raw)
	switch {
	case bytes.HasPrefix(raw, []byte("[")):
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, fmt.Errorf("write JSON: %w", err)
		}
		if items == nil {
			items = []json.RawMessage{}
		}
		for i, it := range items {
			items[i] = withV(it)
		}
		if raw, err = json.Marshal(items); err != nil {
			return nil, fmt.Errorf("write JSON: %w", err)
		}
	default:
		raw = withV(raw)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return nil, fmt.Errorf("write JSON: %w", err)
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// withV puts "v": 1 first in an object unless it already begins with "v".
// Any other value stays as it is.
func withV(obj json.RawMessage) json.RawMessage {
	obj = bytes.TrimSpace(obj)
	if !bytes.HasPrefix(obj, []byte("{")) {
		return obj
	}
	rest := bytes.TrimSpace(obj[1:])
	if bytes.HasPrefix(rest, []byte(`"v":`)) {
		return obj
	}
	v := fmt.Sprintf(`{"v":%d`, jsonVersion)
	if bytes.Equal(rest, []byte("}")) {
		return json.RawMessage(v + "}")
	}
	return json.RawMessage(v + "," + string(rest))
}

// errorJSON is an error as one JSON line on stderr (cli-spec 7.4).
type errorJSON = schema.Error

func reportErrorJSON(err error, cmd *cobra.Command) errorJSON {
	r := describe(err, cmd)
	code := exitCode(r.kind)
	var data json.RawMessage
	if json.Valid(r.data) {
		data = r.data
	}
	return errorJSON{
		Code:        r.code,
		Kind:        r.kind.String(),
		Message:     r.msg,
		Try:         r.try,
		Exit:        code,
		Suggestions: r.suggestions,
		Data:        data,
	}
}

// printJSON writes the report as one JSON line on w, and returns its exit
// code.
func (r report) printJSON(w io.Writer) int {
	code := exitCode(r.kind)
	var data json.RawMessage
	if json.Valid(r.data) {
		data = r.data
	}
	line, _ := json.Marshal(schema.ErrorLine{
		V: jsonVersion,
		Error: schema.Error{
			Code:        r.code,
			Kind:        r.kind.String(),
			Message:     r.msg,
			Try:         r.try,
			Exit:        code,
			Suggestions: r.suggestions,
			Data:        data,
		},
	})
	fmt.Fprintf(w, "%s\n", jsonSafe(line))
	return code
}

// jsonAsked reports whether the command line asks for JSON. When the
// flags of the command that ran parsed, it is their --json, so a last
// --json=false counts. When they did not, the line is read as the parser
// reads it, wherever it stopped (flagOn).
func jsonAsked(cmd *cobra.Command, args []string) bool {
	if cmd != nil && cmd.Annotations[parseFailed] == "" {
		return jsonOn(cmd)
	}
	return flagOn(cmd, args, "json")
}

// colourAsked reports whether the command line leaves colour on: neither
// --no-color, which the run may not have read when the line did not parse
// (flagOn), nor NO_COLOR nor TERM=dumb.
func colourAsked(cmd *cobra.Command, args []string, f *os.File) bool {
	return !flagOn(cmd, args, "no-color") && colourOn(f)
}

func colourAskedIO(cmd *cobra.Command, args []string, ios *IOStreams) bool {
	return !flagOn(cmd, args, "no-color") && ios.ColorEnabled()
}

// flagOn reports whether args turn the bool flag name on, as the flags of
// cmd read the line, and as pflag does: before any "--", a word that is
// another flag's value, such as --json in "--debug-file --json", is no
// flag, --name=<bool> counts by its value, and the last one wins. For
// commands with DisableFlagParsing (such as run), words past the CLI-owned
// flag prefix are ignored. Without cmd, the flags of the top command read it.
func flagOn(cmd *cobra.Command, args []string, name string) bool {
	var parsed []word
	if cmd != nil {
		parsed = commandWords(cmd, args)
	} else {
		parsed = words(Root().PersistentFlags(), args)
	}
	on := false
	for _, w := range parsed {
		if !w.isFlag {
			continue
		}
		a := args[w.at]
		if a == "--"+name {
			on = true
		} else if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			if b, err := strconv.ParseBool(v); err == nil {
				on = b
			}
		}
	}
	return on
}

// beforeAttach is the check of new and resume before any lookup and any
// remote work: --json needs --detach, and an attach needs a terminal
// (cli-spec 9.3, rule 2). So a script without a terminal opens no
// connection, and starts or resumes no session.
func beforeAttach(cmd *cobra.Command, asJSON, detach bool) error {
	switch {
	case detach:
		return nil
	case asJSON:
		return needsDetach(cmd)
	}
	return attachNeedsATerminal(cmd)
}

// attachNeedsATerminal is the error of new or resume without --detach when
// stdin or stdout is not a terminal, or nil. Its Try: line puts --detach
// before any "--".
func attachNeedsATerminal(cmd *cobra.Command) error {
	if ioOf(cmd).IsTerminal() {
		return nil
	}
	return &client.UserError{
		Msg:  shortPath(cmd) + " attaches, so it needs a terminal",
		Hint: prompts(cmd).withFlags("--detach"),
		Code: "no_terminal",
		Kind: client.KindUsage,
	}
}

// needsDetach is the error of --json on new or resume without --detach.
// Its Try: line puts --detach before any "--".
func needsDetach(cmd *cobra.Command) error {
	return &client.UserError{
		Msg:  "--json needs --detach, because an attached session owns the terminal",
		Hint: prompts(cmd).withFlags("--detach"),
		Code: "json_needs_detach",
		Kind: client.KindUsage,
	}
}
