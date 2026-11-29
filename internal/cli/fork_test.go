package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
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
