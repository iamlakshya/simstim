//go:build unix

package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestServeSSHExecOverlaysArgsEnvAndProtectsBrandPrefix(t *testing.T) {
	workDir := t.TempDir()
	runDir := t.TempDir()
	sup, ctl, _, _, cleanup := startTestGuestRunner(t, runDir)
	defer cleanup()
	if ctl == nil {
		t.Fatal("missing ctl stream")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	idKey := brand.Env("SESSION")
	st, err := sup.Open(ctx, link.KindExec, ExecHeader{
		ID:      "ssh-env-1",
		Session: "",
		Mode:    "ssh",
		SSH: &api.SSHExecArgs{
			Command: `printf '%s|%s|%s' "$EXPOSED_TOK" "$EXTRA_VAR" "$` + idKey + `"`,
			Env: map[string]string{
				"EXPOSED_TOK": "exp-val-99",
				"EXTRA_VAR":   "hello",
				idKey:         "spoofed",
			},
		},
	})
	if err != nil {
		t.Fatalf("open ssh exec stream: %v", err)
	}
	defer st.Close()
	_ = workDir

	r := bufio.NewReader(st)
	f, err := proto.Read(r)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("ssh exec start resp = (%+v, %v), want OK", resp, err)
	}
	var stdout strings.Builder
	var ended proto.Ended
	for {
		fr, ferr := proto.Read(r)
		if ferr != nil {
			if errors.Is(ferr, io.EOF) {
				break
			}
			t.Fatalf("read frame: %v", ferr)
		}
		switch fr.Type {
		case proto.TOutput:
			if len(fr.Payload) > 1 && fr.Payload[0] == host.SSHStreamStdout {
				stdout.Write(fr.Payload[1:])
			}
		case proto.TEnded:
			_ = json.Unmarshal(fr.Payload, &ended)
			goto done
		default:
		}
	}
done:
	if ended.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", ended.ExitCode)
	}
	want := "exp-val-99|hello|"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
}
