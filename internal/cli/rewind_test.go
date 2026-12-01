package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestRewindCLIListConfirmExecuteAndErrors(t *testing.T) {
	_, tr := withFake(t, nil)
	h := client.Host{
		Name:    "box",
		SSH:     "box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 11, 29, 10, 15, 0, 0, time.UTC)
	cp1Time := now.Add(-1 * time.Minute)
	cp2Time := now.Add(-5 * time.Minute)
	cp1Name := cp1Time.Format(api.CheckpointTimeFormat)
	cp2Name := cp2Time.Format(api.CheckpointTimeFormat)

	oidCur := strings.Repeat("c", 40)
	oidCP1 := strings.Repeat("b", 40)
	oidCP2 := strings.Repeat("a", 40)

	sess := api.SessionInfo{
		ID: "abcd2345", Name: "auth-fix", Agent: "claude", Cwd: "/work/app",
		State: api.StateWorking, Alive: true, CreatedAt: now.Add(-10 * time.Minute), Since: now,
		Cols: 80, Rows: 24,
		Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Checkpoints: 10},
	}

	tr.Features = []string{"sandbox", api.FeatureRewind}
	tr.Answers = map[string]any{
		api.OpLs: []api.SessionInfo{sess},
		api.OpCheckpoints: api.CheckpointsResult{
			ID:          sess.ID,
			Name:        sess.Name,
			MaxKeep:     10,
			CurrentRefs: map[string]string{"main": oidCur, "wip": oidCur},
			Checkpoints: []api.CheckpointMeta{
				{Index: 1, Name: cp1Name, CreatedAt: cp1Time, Refs: map[string]string{"main": oidCP1}},
				{Index: 2, Name: cp2Name, CreatedAt: cp2Time, Refs: map[string]string{"main": oidCP2}},
			},
		},
		api.OpRewind: api.RewindResult{
			ID:         sess.ID,
			Checkpoint: cp2Name,
			PreRewind:  now.Format(api.CheckpointTimeFormat),
			Session:    sess,
		},
	}

	t.Run("list text and json match schema", func(t *testing.T) {
		out, _, err := runApart(t, "rewind", "box/auth-fix", "--list")
		if err != nil {
			t.Fatalf("rewind --list: %v", err)
		}
		if !strings.Contains(out, cp1Name) || !strings.Contains(out, cp2Name) || !strings.Contains(out, "main@aaaaaaa") {
			t.Errorf("rewind --list text:\n%s", out)
		}

		rawJSON := okJSON(t, "rewind", "box/auth-fix", "--list", "--json")
		if err := schema.ValidateCLIOutput("rewind_list", []byte(rawJSON)); err != nil {
			t.Fatalf("rewind --list --json failed schema validation: %v\n%s", err, rawJSON)
		}
		var got schema.RewindList
		if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
			t.Fatal(err)
		}
		if got.Host != "box" || got.ID != sess.ID || len(got.Checkpoints) != 2 || got.CurrentRefs["main"] != oidCur {
			t.Errorf("rewind --list --json = %+v", got)
		}
	})

	t.Run("no-input without -y or number fails with exit 4", func(t *testing.T) {
		got, code := lineErr(t, "rewind", "box/auth-fix", "2", "--no-input")
		if code != 4 || !strings.Contains(got, "-y") {
			t.Errorf("rewind 2 --no-input: exit %d\n%s", code, got)
		}
		got, code = lineErr(t, "rewind", "box/auth-fix", "--no-input")
		if code != 4 || !strings.Contains(got, "checkpoint number") {
			t.Errorf("rewind without number --no-input: exit %d\n%s", code, got)
		}
	})

	t.Run("out-of-range checkpoint fails with exit 3", func(t *testing.T) {
		got, code := lineErr(t, "rewind", "box/auth-fix", "9", "-y")
		if code != 3 || !strings.Contains(got, "has no checkpoint 9: it keeps 2") || !strings.Contains(got, "--list") {
			t.Errorf("rewind 9: exit %d\n%s", code, got)
		}
	})

	t.Run("rewind -y prints confirmation to stderr and leaves stdout empty", func(t *testing.T) {
		out, errOut, err := runApart(t, "rewind", "box/auth-fix", "2", "-y")
		if err != nil {
			t.Fatalf("rewind 2 -y: %v", err)
		}
		if out != "" {
			t.Errorf("rewind 2 -y stdout = %q, want empty", out)
		}
		if !strings.Contains(errOut, "Rewound auth-fix on box to checkpoint 2") ||
			!strings.Contains(errOut, "Undo with: "+brand.Name+" rewind box/"+sess.ID+" 1") {
			t.Errorf("rewind 2 -y stderr =\n%s", errOut)
		}
	})

	t.Run("empty checkpoint list prints notice to stderr and leaves stdout empty", func(t *testing.T) {
		orig := tr.Answers[api.OpCheckpoints]
		tr.Answers[api.OpCheckpoints] = api.CheckpointsResult{
			ID:      sess.ID,
			Name:    sess.Name,
			MaxKeep: 10,
			Paused:  "low disk",
		}
		t.Cleanup(func() { tr.Answers[api.OpCheckpoints] = orig })

		out, errOut, err := runApart(t, "rewind", "box/auth-fix", "--list")
		if err != nil {
			t.Fatalf("rewind --list empty: %v", err)
		}
		if out != "" {
			t.Errorf("rewind --list empty stdout = %q, want empty", out)
		}
		if !strings.Contains(errOut, "No checkpoints yet for auth-fix on box.") ||
			!strings.Contains(errOut, "Checkpoints paused: low disk.") {
			t.Errorf("rewind --list empty stderr =\n%s", errOut)
		}
	})

	t.Run("rewind -y --json validates against schema", func(t *testing.T) {
		rawJSON := okJSON(t, "rewind", "box/auth-fix", "2", "-y", "--json")
		if err := schema.ValidateCLIOutput("rewind", []byte(rawJSON)); err != nil {
			t.Fatalf("rewind --json failed schema validation: %v\n%s", err, rawJSON)
		}
		var got schema.RewindResult
		if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
			t.Fatal(err)
		}
		if got.Checkpoint != cp2Name || got.Host != "box" || got.ID != sess.ID || got.Session.ID != sess.ID {
			t.Errorf("rewind --json = %+v", got)
		}
	})

	t.Run("confirmRewind shows changed branches before asking", func(t *testing.T) {
		var out bytes.Buffer
		p := testPrompts("y\n", &out)
		chosen := api.CheckpointMeta{Index: 2, Name: cp2Name, CreatedAt: cp2Time, Refs: map[string]string{"main": oidCP2}}
		if err := confirmRewind(context.Background(), p, "auth-fix", 2, chosen, map[string]string{"main": oidCur, "wip": oidCur}); err != nil {
			t.Fatalf("confirmRewind: %v", err)
		}
		s := out.String()
		if !strings.Contains(s, "branch main: ccccccc -> aaaaaaa") || !strings.Contains(s, "branch wip: ccccccc -> (absent)") || !strings.Contains(s, "Rewind auth-fix to checkpoint 2") {
			t.Errorf("confirmRewind output =\n%s", s)
		}
	})

	t.Run("rewind_off decorates host name and exits 1", func(t *testing.T) {
		tr.Fail(api.OpCheckpoints, &proto.Error{
			Code:    "rewind_off",
			Message: "checkpoints are off on this host: ext4 cannot clone files",
			Hint:    brand.Name + " host show <host>",
		})
		defer tr.Fail(api.OpCheckpoints, nil)
		got, code := lineErr(t, "rewind", "box/auth-fix", "--list")
		if code != 1 || !strings.Contains(got, "on box: ext4 cannot clone files") || !strings.Contains(got, "host show box") {
			t.Errorf("rewind_off: exit %d\n%s", code, got)
		}
	})
}

func TestCheckpointsShownInHostShowShowAndLS(t *testing.T) {
	// host show reports checkpoints off on ext4 and on on xfs with reflink.
	var extRows, extHints bytes.Buffer
	printSandboxesBlock(&extRows, &extHints, "lab", api.CapProbe{
		OS: "linux", DiskFree: 40 << 30, DiskFS: "ext4", Reflink: false,
	}, "microvm")
	if !strings.Contains(extRows.String(), "checkpoints: off, ext4 cannot clone files") {
		t.Errorf("ext4 host show missing checkpoints off line:\n%s", extRows.String())
	}

	var xfsRows, xfsHints bytes.Buffer
	printSandboxesBlock(&xfsRows, &xfsHints, "lab", api.CapProbe{
		OS: "linux", DiskFree: 40 << 30, DiskFS: "xfs", Reflink: true,
	}, "microvm")
	if !strings.Contains(xfsRows.String(), "checkpoints: on (xfs with reflink)") {
		t.Errorf("xfs host show missing checkpoints on line:\n%s", xfsRows.String())
	}

	// show and ls surface paused / off reasons.
	pausedSess := client.Session{
		ID: "vm123456", Name: "auth-fix", Agent: "claude", State: api.StateWorking,
		Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Checkpoints: 10, CheckpointsPaused: "low disk"},
	}
	if desc := describeSession("box", pausedSess); !strings.Contains(desc, "paused: low disk") {
		t.Errorf("show missing paused checkpoints:\n%s", desc)
	}
	if extra := lsSessionExtra(pausedSess); !strings.Contains(extra, "checkpoints paused: low disk") {
		t.Errorf("ls extra = %q, want checkpoints paused: low disk", extra)
	}

	offSess := client.Session{
		ID: "vm223456", Name: "auth-off", Agent: "claude", State: api.StateWorking,
		Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", CheckpointsOff: "ext4 cannot clone files"},
	}
	if desc := describeSession("box", offSess); !strings.Contains(desc, "off, ext4 cannot clone files") {
		t.Errorf("show missing off checkpoints:\n%s", desc)
	}
	if extra := lsSessionExtra(offSess); !strings.Contains(extra, "checkpoints: off, ext4 cannot clone files") {
		t.Errorf("ls extra = %q, want checkpoints: off, ext4 cannot clone files", extra)
	}
}

func TestConfigCheckAndPolicyMergeCheckpoints(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfgDir := filepath.Join(dir, brand.Name)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Valid config with checkpoints = 0 passes.
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("[sandbox]\ncheckpoints = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runApart(t, "config", "check"); err != nil {
		t.Fatalf("config check valid checkpoints=0 failed: %v", err)
	}

	// Negative checkpoints fails config check.
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("[sandbox]\ncheckpoints = -1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := runApart(t, "config", "check")
	if err == nil || !strings.Contains(out+errOut, "sandbox.checkpoints") {
		t.Errorf("config check negative checkpoints: err=%v\nstdout:\n%s\nstderr:\n%s", err, out, errOut)
	}

	// Policy lock prevents overriding sandbox.checkpoints via --set.
	five := 5
	layers := []api.Layer{
		{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{Checkpoints: &five}}},
	}
	sessLayer := api.Layer{Kind: api.LayerSession}
	if err := client.ApplySetOverride(&sessLayer, "sandbox.checkpoints=0"); err != nil {
		t.Fatalf("ApplySetOverride: %v", err)
	}
	if _, err := grant.Merge(append(layers, sessLayer), grant.MergeOptions{}); err == nil {
		t.Fatal("expected policy_locked when overriding locked sandbox.checkpoints")
	} else if _, locked := grant.IsPolicyLocked(err); !locked {
		t.Fatalf("err = %v, want PolicyLockedError", err)
	}
}
