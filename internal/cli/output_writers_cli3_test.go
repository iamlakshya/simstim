package cli

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestCLI3StdoutPrintersPropagateWriteErrors(t *testing.T) {
	boom := errors.New("broken stdout pipe")
	fw := failingOutWriter{err: boom}

	if err := printPolicySnapshot(fw, api.PolicySnapshot{Level: api.LevelProcess}); !errors.Is(err, boom) {
		t.Fatalf("printPolicySnapshot err = %v, want %v", err, boom)
	}
	if err := printPolicyCheck(fw, grant.Decision{Action: "allow", Door: "net", Target: "example.com", Layer: "all"}); !errors.Is(err, boom) {
		t.Fatalf("printPolicyCheck err = %v, want %v", err, boom)
	}

	cmd := &cobra.Command{}
	attachIO(cmd, &IOStreams{Out: fw, ErrOut: &bytes.Buffer{}})
	cmd.SetContext(context.Background())
	if err := printPolicyApplyDiffs(cmd, []client.SessionPolicyDiff{{Host: "box", SessionID: "s1"}}); !errors.Is(err, boom) {
		t.Fatalf("printPolicyApplyDiffs err = %v, want %v", err, boom)
	}
	if err := printPorts(fw, []client.Port{{Port: 3000, Address: "127.0.0.1", Process: "node", PID: 1}}); !errors.Is(err, boom) {
		t.Fatalf("printPorts err = %v, want %v", err, boom)
	}
	if err := printPruneTable(fw, []pruneHostJSON{{Host: "box", Sessions: []api.PruneSession{{ID: "s1", Action: "removed"}}}}, false); !errors.Is(err, boom) {
		t.Fatalf("printPruneTable err = %v, want %v", err, boom)
	}
	if err := outputPruneResult(cmd, []pruneHostJSON{{Host: "box", Sessions: []api.PruneSession{{ID: "s1", Action: "removed"}}}}, false, false); !errors.Is(err, boom) {
		t.Fatalf("outputPruneResult err = %v, want %v", err, boom)
	}
	if err := printScrollback(fw, []client.Session{{Name: "a", Agent: "claude", Alive: true, FullScreen: true}}); !errors.Is(err, boom) {
		t.Fatalf("printScrollback err = %v, want %v", err, boom)
	}

	// Verify policy log snapshot propagates stdout write errors.
	lh := newLiveTestHost("box")
	lh.addSandbox(t, "log12345", "work", []api.Layer{
		{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Preset: "balanced"}, Network: &api.LayerNetwork{Unknown: "deny"}},
	}, 0)
	registerMultiLiveHosts(t, lh)
	logCmd := policyLogCmd()
	attachIO(logCmd, &IOStreams{Out: fw, ErrOut: &bytes.Buffer{}})
	logCmd.SetContext(withApp(context.Background(), defaultApp()))
	if err := runPolicyLogSnapshot(logCmd, "box/work", "", "", false); !errors.Is(err, boom) {
		t.Fatalf("runPolicyLogSnapshot err = %v, want %v", err, boom)
	}
}
