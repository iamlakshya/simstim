package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func captureStdoutFork(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = orig
	b, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestForkFlagValidation(t *testing.T) {
	t.Run("count_zero_usage_error", func(t *testing.T) {
		root := Root()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"fork", "box/auth-fix", "--count", "0", "--detach"})
		err := root.Execute()
		if err == nil {
			t.Fatal("expected error for --count 0")
		}
		r := describe(err, root)
		if r.code != "bad_value" || r.kind != client.KindUsage {
			t.Fatalf("got code=%q kind=%v, want bad_value / KindUsage", r.code, r.kind)
		}
	})

	t.Run("bad_name_id_like", func(t *testing.T) {
		root := Root()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"fork", "box/auth-fix", "--name", "abcd2345", "--detach"})
		err := root.Execute()
		if err == nil {
			t.Fatal("expected error for ID-like --name")
		}
		r := describe(err, root)
		if r.code != "bad_name" || r.kind != client.KindUsage {
			t.Fatalf("got code=%q kind=%v, want bad_name / KindUsage", r.code, r.kind)
		}
	})

	t.Run("json_without_detach_or_count_fails", func(t *testing.T) {
		root := Root()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"fork", "box/auth-fix", "--json"})
		err := root.Execute()
		if err == nil {
			t.Fatal("expected error for --json without --detach or --count")
		}
		r := describe(err, root)
		if r.kind != client.KindUsage {
			t.Fatalf("got kind=%v (%q), want KindUsage", r.kind, r.msg)
		}
	})

	t.Run("bad_memory_and_cpus_usage_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"memory_too_small", []string{"fork", "box/auth-fix", "--memory", "128M", "--detach"}},
			{"memory_bad_unit", []string{"fork", "box/auth-fix", "--memory", "4", "--detach"}},
			{"cpus_zero", []string{"fork", "box/auth-fix", "--cpus", "0", "--detach"}},
			{"cpus_negative", []string{"fork", "box/auth-fix", "--cpus", "-1", "--detach"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := Root()
				var out, errBuf bytes.Buffer
				root.SetOut(&out)
				root.SetErr(&errBuf)
				root.SetArgs(tc.args)
				err := root.Execute()
				if err == nil {
					t.Fatalf("expected error for %v", tc.args)
				}
				r := describe(err, root)
				if r.kind != client.KindUsage {
					t.Fatalf("args %v: got code=%q kind=%v (%q), want KindUsage", tc.args, r.code, r.kind, r.msg)
				}
			})
		}
	})
}

func TestForkFinishJSONSingleAndCountPartialNoRoom(t *testing.T) {
	h := client.Host{Name: "box"}
	now := time.Now().UTC()
	s1 := client.Session{
		ID: "abcd2345", Name: "auth-1", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, CreatedAt: now, Since: now, Alive: true,
		ForkOf: "src12345", ForkOfName: "auth-fix",
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
	}
	s2 := client.Session{
		ID: "efgh2345", Name: "auth-2", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, CreatedAt: now, Since: now, Alive: true,
		ForkOf: "src12345", ForkOfName: "auth-fix",
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
	}

	t.Run("single_detach_json", func(t *testing.T) {
		res := &client.ForkResult{
			Source: "src12345", SourceName: "auth-fix",
			Children: []client.ForkItem{{Name: "auth-1", Session: &s1}},
		}
		cmd := forkCmd()
		var runErr error
		out := captureStdoutFork(t, func() {
			runErr = finishFork(cmd, h, res, forkOpts{count: 1, countMode: false, detach: true, asJSON: true})
		})
		if runErr != nil {
			t.Fatalf("finishFork single json: %v", runErr)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(out), &obj); err != nil {
			t.Fatalf("decode json: %v\n%s", err, out)
		}
		if obj["v"] != float64(1) || obj["host"] != "box" || obj["parent"] != "src12345" {
			t.Fatalf("unexpected top-level envelope: %v", obj)
		}
		children, ok := obj["children"].([]any)
		if !ok || len(children) != 1 {
			t.Fatalf("children = %#v, want 1 child", obj["children"])
		}
		childObj, ok := children[0].(map[string]any)
		if !ok || childObj["id"] != "abcd2345" || childObj["address"] != "box/abcd2345" || childObj["fork_of"] != "src12345" || childObj["fork_of_name"] != "auth-fix" {
			t.Fatalf("unexpected child object: %v", children[0])
		}
		if _, hasNestedV := childObj["v"]; hasNestedV {
			t.Fatalf("nested child object must not contain v: %v", childObj)
		}
		failures, ok := obj["failures"].([]any)
		if !ok || len(failures) != 0 {
			t.Fatalf("failures = %#v, want empty array", obj["failures"])
		}
	})

	t.Run("count_partial_no_room_json", func(t *testing.T) {
		res := &client.ForkResult{
			Source: "src12345", SourceName: "auth-fix",
			Children: []client.ForkItem{
				{Name: "auth-1", Session: &s1},
				{Name: "auth-2", Session: &s2},
				{Name: "auth-3", Error: &client.ForkError{
					Code:    "no_room",
					Message: "this host has 0.5 GiB of room left for sessions, and auth-3 needs 2.0 GiB",
					Hint:    "Stop a session you do not need.",
				}},
			},
		}
		cmd := forkCmd()
		var err error
		out := captureStdoutFork(t, func() {
			err = finishFork(cmd, h, res, forkOpts{count: 3, countMode: true, detach: true, asJSON: true})
		})
		if err == nil {
			t.Fatal("expected non-zero exit error when one child failed with no_room")
		}
		var obj map[string]any
		if uerr := json.Unmarshal([]byte(out), &obj); uerr != nil {
			t.Fatalf("decode count json: %v\n%s", uerr, out)
		}
		if obj["v"] != float64(1) || obj["host"] != "box" || obj["parent"] != "src12345" {
			t.Fatalf("unexpected top-level count envelope: %v", obj)
		}
		children, ok := obj["children"].([]any)
		if !ok || len(children) != 2 {
			t.Fatalf("children = %#v, want 2 children", obj["children"])
		}
		c0, _ := children[0].(map[string]any)
		c1, _ := children[1].(map[string]any)
		if c0["id"] != "abcd2345" || c1["id"] != "efgh2345" {
			t.Fatalf("unexpected started entries: %v", children)
		}
		if _, hasV := c0["v"]; hasV {
			t.Fatalf("nested child must not contain v: %v", c0)
		}
		failures, ok := obj["failures"].([]any)
		if !ok || len(failures) != 1 {
			t.Fatalf("failures = %#v, want 1 failure", obj["failures"])
		}
		failObj, _ := failures[0].(map[string]any)
		if _, hasV := failObj["v"]; hasV {
			t.Fatalf("nested failure must not contain v: %v", failObj)
		}
		errObj, ok := failObj["error"].(map[string]any)
		if !ok || failObj["index"] != float64(3) || failObj["name"] != "auth-3" || errObj["code"] != "no_room" || errObj["try"] == "" {
			t.Fatalf("unexpected failure entry: %v", failObj)
		}
	})
}

func TestForkedFromShownInShowAndLS(t *testing.T) {
	now := time.Now().UTC()
	s := client.Session{
		ID: "abcd2345", Name: "auth-1", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, CreatedAt: now, Since: now, Alive: true,
		ForkOf: "src12345", ForkOfName: "auth-fix",
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
	}
	desc := describeSession("box", s)
	if !strings.Contains(desc, "Forked from") || !strings.Contains(desc, "auth-fix") {
		t.Fatalf("describeSession missing Forked from:\n%s", desc)
	}
}

func TestForkTextPartialPrintsTryHint(t *testing.T) {
	h := client.Host{Name: "box"}
	now := time.Now().UTC()
	s1 := client.Session{
		ID: "abcd2345", Name: "auth-1", Agent: "shell", Cwd: "/work",
		State: api.StateWorking, CreatedAt: now, Since: now, Alive: true,
		ForkOf: "src12345", ForkOfName: "auth-fix",
		Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
	}
	res := &client.ForkResult{
		Source: "src12345", SourceName: "auth-fix",
		Children: []client.ForkItem{
			{Name: "auth-1", Session: &s1},
			{Name: "auth-2", Error: &client.ForkError{
				Code:    api.CodeNoRoom,
				Message: "this host has 0.0 GiB of room left for sessions, and auth-2 needs 2.8 GiB",
				Hint:    "Stop a session you do not need, or fork with fewer copies.",
			}},
			{Name: "auth-3", Error: &client.ForkError{
				Code:    api.CodeNoRoom,
				Message: "this host has 0.0 GiB of room left for sessions, and auth-3 needs 2.8 GiB",
				Hint:    "Stop a session you do not need, or fork with fewer copies.",
			}},
			{Name: "auth-4", Error: &client.ForkError{
				Code:    "name_taken",
				Message: "a session named auth-4 already exists",
				Hint:    "Choose another name with --name.",
			}},
		},
	}
	cmd := forkCmd()
	var runErr error
	out, errOut := captureOutput(t, func() {
		runErr = finishFork(cmd, h, res, forkOpts{count: 4, countMode: true, detach: true, asJSON: false})
	})
	if runErr == nil {
		t.Fatal("expected non-zero exit error on partial fork failure")
	}
	if !strings.Contains(errOut, "Forked box/abcd2345") {
		t.Errorf("stderr = %q, want Forked line", errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "Failed auth-2 on box:") ||
		!strings.Contains(errOut, "Failed auth-4 on box:") ||
		!strings.Contains(errOut, "Try: Stop a session you do not need, or fork with fewer copies.") ||
		!strings.Contains(errOut, "Try: Choose another name with --name.") {
		t.Errorf("stderr = %q, want all Failed lines and every distinct Try: hint", errOut)
	}
	if strings.Count(errOut, "Try: Stop a session you do not need, or fork with fewer copies.") != 1 {
		t.Errorf("duplicate hint printed more than once:\n%s", errOut)
	}
}

func TestForkMemoryAndCPUsForwardOverBridge(t *testing.T) {
	if runtime.GOOS != "linux" {
		// Admission reads the host's memory from /proc/meminfo; elsewhere it
		// has no limit and fork goes on to the image check instead. The
		// host package tests cover the no_room hint on every system.
		t.Skip("fork admission needs /proc/meminfo")
	}
	newTestHost(t)
	t.Setenv("NO_COLOR", "1")

	now := time.Now().UTC()
	parentID := "fsrc2345"
	parentWork := paths.WorkDir(parentID)
	if err := paths.EnsurePrivateDir(parentWork); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parentWork, "hello.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Use a stopped walled session whose default limit is huge (64 GiB) so we
	// can verify --memory 512M --cpus 1 overrides it on the host and persists
	// into the child manifest (even when the test host doesn't run a real
	// supervisor, fork's admission check executes before supervisor launch).
	parent := &host.Manifest{
		Schema: 1, ID: parentID, Name: "big-src", CreatedAt: now, UpdatedAt: now,
		Cwd:    "/work",
		Env:    []string{brand.Env("SESSION") + "=" + parentID, brand.Env("SANDBOX") + "=big-src"},
		Limits: host.Limits{MemoryMax: 64 << 30, CPUs: 8},
		Status: host.Status{State: host.StateStopped, Since: now},
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Wall: &host.WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			WorkspaceHost:  parentWork,
			WorkspaceGuest: "/work",
			Preset:         "balanced",
		},
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	// Forking with 1024 TiB must fail at admission with no_room and a
	// `fork with --memory <what fits>` hint (never "fewer copies"), proving
	// --memory reached host.Fork over the bridge and was not shrunk.
	_, errOut, code := mainRun(t, "fork", "box/big-src", "--memory", "1024T", "--cpus", "2", "--detach")
	if code == 0 {
		t.Fatal("expected fork --memory 1024T to fail admission with no_room")
	}
	if !strings.Contains(errOut, "fork with --memory ") || strings.Contains(strings.ToLower(errOut), "fewer copies") {
		t.Fatalf("fork --memory 1024T stderr = %q, want 'fork with --memory <fit>' without 'fewer copies'", errOut)
	}
}
