package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// TokenLoginTimeout bounds a local interactive subscription-token command so
// an abandoned browser flow cannot hang indefinitely.
var TokenLoginTimeout = 10 * time.Minute

// maxTokenLoginOutput caps how many bytes a local token-login command may emit.
const maxTokenLoginOutput = 4 << 20

// RunTokenLogin executes argv locally (in a PTY on Unix so interactive browser
// OAuth flows work cleanly), relays non-secret output to out while hiding any
// token starting with prefix, and returns the captured token bytes.
func RunTokenLogin(ctx context.Context, argv []string, prefix string, in io.Reader, out io.Writer) ([]byte, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, &UserError{
			Msg:  "token login command is empty",
			Hint: "Pass a valid agent name to `agents login --token`.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if strings.TrimSpace(prefix) == "" {
		return nil, &UserError{
			Msg:  "token prefix is empty",
			Hint: "Pass a valid agent name to `agents login --token`.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return nil, fmt.Errorf("find %s: %w", argv[0], err)
	}
	cctx, cancel := context.WithTimeout(ctx, TokenLoginTimeout)
	defer cancel()

	filter := NewTokenStreamFilter(prefix, out)
	defer filter.Clear()

	err := runTokenLoginPlatform(cctx, argv, in, filter)
	filter.Flush()

	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, stoppedBefore("finish token login", ctx.Err())
		}
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, &UserError{
				Msg:  fmt.Sprintf("%s timed out after %s", strings.Join(argv, " "), TokenLoginTimeout),
				Hint: fmt.Sprintf("Run `%s` again and finish the browser sign-in.", strings.Join(argv, " ")),
				Code: "token_login_failed",
			}
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, &UserError{
				Msg:  fmt.Sprintf("%s failed (exit code %d)", strings.Join(argv, " "), ee.ExitCode()),
				Hint: fmt.Sprintf("Run `%s` yourself to see what went wrong.", strings.Join(argv, " ")),
				Code: "token_login_failed",
			}
		}
		return nil, &UserError{
			Msg:  "could not run " + strings.Join(argv, " "),
			Hint: fmt.Sprintf("Run `%s` yourself to see what went wrong.", strings.Join(argv, " ")),
			Code: "token_login_failed",
		}
	}
	tok, ok := filter.Token()
	if !ok {
		return nil, &UserError{
			Msg:  fmt.Sprintf("%s finished without printing a token starting with %q", strings.Join(argv, " "), prefix),
			Hint: fmt.Sprintf("Run `%s` directly and pipe the token to `secret set`.", strings.Join(argv, " ")),
			Code: "token_not_found",
		}
	}
	return tok, nil
}
