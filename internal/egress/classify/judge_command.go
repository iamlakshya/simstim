package classify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

const (
	maxCommandStdoutBytes = 16 << 10
	maxCommandStderrBytes = 4 << 10
)

// CommandJudge runs a user-configured host program (never via a shell), writes
// one JSON JudgeRequest line to stdin, and reads one JSON JudgeAnswer from
// stdout (isolation spec 7.8).
type CommandJudge struct {
	argv []string
}

// NewCommandJudge parses command into argv without invoking a shell. If command
// directly names an existing file path (including paths containing spaces), it
// is used verbatim as argv[0].
func NewCommandJudge(command string) (*CommandJudge, error) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return nil, errors.New(`classify: command judge requires classifier.command. Try: set command to a program path on the host`)
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") {
		return nil, errors.New("classify: command contains control characters. Try: put the judge command on one line")
	}
	if fi, err := os.Stat(trimmed); err == nil && !fi.IsDir() {
		return &CommandJudge{argv: []string{trimmed}}, nil
	}
	argv, err := splitCommandArgv(trimmed)
	if err != nil || len(argv) == 0 {
		return nil, fmt.Errorf("classify: parse classifier.command %q: %w. Try: pass an executable path and optional arguments", command, err)
	}
	return &CommandJudge{argv: argv}, nil
}

// Judge executes the configured command with req JSON on stdin and parses the
// JSON answer from stdout. Non-zero exit, timeout or malformed output returns
// an error so Classifier falls back to unsure and notes judge_unavailable once.
func (j *CommandJudge) Judge(ctx context.Context, req JudgeRequest) (JudgeAnswer, error) {
	payload, err := BuildUserPayload(req)
	if err != nil {
		return JudgeAnswer{}, err
	}
	payload = append(payload, '\n')

	cmd := exec.CommandContext(ctx, j.argv[0], j.argv[1:]...)
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr limitedBuffer
	stdout.max = maxCommandStdoutBytes
	stderr.max = maxCommandStderrBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return JudgeAnswer{}, fmt.Errorf("classify: judge command failed (%s): %w", SanitiseReason(msg), err)
		}
		return JudgeAnswer{}, fmt.Errorf("classify: judge command failed: %w", err)
	}
	ans, ok := ParseJudgeAnswerJSON(stdout.Bytes())
	if !ok {
		return JudgeAnswer{}, errors.New("classify: judge command returned invalid JSON verdict")
	}
	return ans, nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) Bytes() []byte  { return l.buf.Bytes() }
func (l *limitedBuffer) String() string { return l.buf.String() }

// splitCommandArgv splits a single-line command string into argv supporting
// single and double quotes and backslash escapes without invoking a shell.
func splitCommandArgv(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	quote := rune(0)
	escaped := false

	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if quote != 0 {
			if r == '\\' && quote == '"' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
			continue
		}
		switch {
		case r == '\\':
			escaped = true
			inToken = true
		case r == '\'' || r == '"':
			quote = r
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if escaped || quote != 0 {
		return nil, errors.New("unterminated quote or escape")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}
