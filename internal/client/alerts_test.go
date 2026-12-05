package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

func TestAlertsNeedANewHelper(t *testing.T) {
	c := &Conn{Host: Host{Name: "box"}, Features: []string{"ports", "folders"}}
	_, err := c.Alerts(context.Background())
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "helper_old" || !strings.Contains(ue.Msg, "too old for alerts") || !strings.Contains(ue.Hint, "host upgrade box") {
		t.Errorf("an old helper gave %v", err)
	}
	c.Features = append(c.Features, "alerts")
	if c.needAlerts() != nil || !c.HasFeature("alerts") {
		t.Error("a helper with alerts was refused")
	}
}

func TestCallAlertsUnknownOpDoesNotReturnNil(t *testing.T) {
	for _, tc := range []struct {
		name string
		code string
		msg  string
	}{
		{name: "unknown_op code", code: "unknown_op", msg: "unsupported alerts.set"},
		{name: "unknown request prefix", code: "bad_request", msg: "unknown request alerts.set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			defer c2sR.Close()
			defer s2cW.Close()

			c := &Conn{
				Host:     Host{Name: "my box"},
				Features: []string{"alerts"},
				w:        proto.NewWriter(c2sW),
				stdin:    c2sW,
				pending:  map[uint64]chan proto.Response{},
				stream:   make(chan proto.Frame, 4),
				done:     make(chan struct{}),
			}
			go func() {
				defer s2cW.Close()
				r := bufio.NewReader(c2sR)
				w := proto.NewWriter(s2cW)
				for {
					f, err := proto.Read(r)
					if err != nil {
						return
					}
					if f.Type == proto.TRequest {
						var req proto.Request
						if err := json.Unmarshal(f.Payload, &req); err != nil {
							return
						}
						_ = w.WriteJSON(proto.TResponse, proto.Response{
							ID:    req.ID,
							OK:    false,
							Error: &proto.Error{Code: tc.code, Message: tc.msg},
						})
					}
				}
			}()
			c.wg.Add(1)
			go func() {
				defer c.wg.Done()
				c.readLoop(bufio.NewReader(s2cR))
			}()
			defer c.Close()

			_, err := c.Alerts(context.Background())
			var ue *UserError
			if !errors.As(err, &ue) || ue.Code != "helper_old" || !strings.Contains(ue.Hint, "host upgrade 'my box'") {
				t.Fatalf("Alerts(%s) = %#v, want helper_old with quoted host upgrade hint", tc.name, err)
			}
		})
	}
}

func TestSecretFromCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	ctx := context.Background()
	if tok, err := SecretFromCommand(ctx, "printf 'tk_test\\n'"); err != nil || tok != "tk_test" {
		t.Errorf("SecretFromCommand = %q, %v", tok, err)
	}
	for _, line := range []string{"echo tk_test_leak; exit 1", "true", "printf 'tk_a\\ntk_b\\n'"} {
		_, err := SecretFromCommand(ctx, line)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Hint == "" {
			t.Errorf("%q: err = %v, want a hint", line, err)
		}
		if err != nil && strings.Contains(err.Error(), "tk_") {
			t.Errorf("%q: the error shows the output: %v", line, err)
		}
	}

	// Oversized stdout (> 64 KiB) is capped and rejected with token_command.
	_, err := SecretFromCommand(ctx, "head -c 70000 /dev/zero | tr '\\0' 'a'")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "token_command" || !strings.Contains(ue.Msg, "64 KiB") {
		t.Fatalf("oversized SecretFromCommand = %#v, want token_command 64 KiB error", err)
	}

	// Respects SecretTimeout even when caller context has no deadline.
	origTimeout := SecretTimeout
	SecretTimeout = 120 * time.Millisecond
	t.Cleanup(func() { SecretTimeout = origTimeout })
	_, err = SecretFromCommand(ctx, "exec sleep 5")
	if !errors.As(err, &ue) || ue.Code != "token_command" || !strings.Contains(ue.Msg, "did not finish") {
		t.Fatalf("timed-out SecretFromCommand = %#v, want token_command timeout", err)
	}
}
