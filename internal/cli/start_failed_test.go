package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestFailedStartNamesLeftSessionInJSONAndText(t *testing.T) {
	const id = "zrj4mibd"
	const img = "docker.io/library/buildpack-deps:trixie-scm"
	rawData, _ := json.Marshal(api.StartFailedData{ID: id})
	startFailPE := &proto.Error{
		Code:    "start_failed",
		Message: "shell is not in the session's image " + img + " (not found on PATH)",
		Hint:    "Check the session log with the host doctor.",
		Data:    rawData,
	}

	setupHost := func(t *testing.T) {
		t.Helper()
		_, tr := withFake(t, []client.Session{{
			ID: "src23456", Name: "app", Agent: "claude", Cwd: "/work",
			State: api.StateWorking, Alive: true, CreatedAt: time.Now().UTC(), Since: time.Now().UTC(),
			Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "process"},
		}})
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")
		t.Setenv(noInputEnv, "1")

		tr.Features = []string{"sandbox", api.FeatureFork, "spawn"}
		tr.Fail(api.OpNew, startFailPE)
		tr.Fail(api.OpFork, startFailPE)

		h := client.Host{
			Name:      "box",
			Trusted:   true,
			WallFloor: api.LevelProcess,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-box"},
		}
		if err := saveHost(t.Context(), h); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("new --detach --json includes id and address in error.data", func(t *testing.T) {
		setupHost(t)
		out, errOut, code := mainRun(t, "new", "box", "--wall", "process", "--detach", "--json", "--", "shell")
		if code != 1 || out != "" {
			t.Fatalf("code=%d (want 1) out=%q err=%q", code, out, errOut)
		}
		if err := schema.Validate("error", []byte(errOut)); err != nil {
			t.Fatalf("error JSON failed schema validation: %v\n%s", err, errOut)
		}
		var line schema.ErrorLine
		if err := json.Unmarshal([]byte(errOut), &line); err != nil {
			t.Fatalf("decode error line: %v\n%s", err, errOut)
		}
		if line.Error.Code != "start_failed" {
			t.Errorf("code = %q, want start_failed", line.Error.Code)
		}
		if line.Error.Try != brand.Name+" rm box/"+id {
			t.Errorf("try = %q, want %q", line.Error.Try, brand.Name+" rm box/"+id)
		}
		if !strings.Contains(line.Error.Message, "not in the session's image "+img) || strings.Contains(line.Error.Message, "on this host") {
			t.Errorf("message = %q", line.Error.Message)
		}
		var data api.StartFailedData
		if err := json.Unmarshal(line.Error.Data, &data); err != nil {
			t.Fatalf("unmarshal error.data (%q): %v", string(line.Error.Data), err)
		}
		if data.ID != id || data.Address != "box/"+id {
			t.Fatalf("error.data = %+v, want id=%q address=box/%s", data, id, id)
		}
	})

	t.Run("new --detach text names left session with one Try line", func(t *testing.T) {
		setupHost(t)
		out, errOut, code := mainRun(t, "new", "box", "--wall", "process", "--detach", "--", "shell")
		if code != 1 || out != "" {
			t.Fatalf("code=%d (want 1) out=%q err=%q", code, out, errOut)
		}
		if !strings.Contains(errOut, "not in the session's image "+img) || strings.Contains(errOut, "on this host") {
			t.Errorf("stderr = %q", errOut)
		}
		if !strings.Contains(errOut, "Errored session box/"+id+" was left on box") {
			t.Errorf("stderr lacked left session note:\n%s", errOut)
		}
		if strings.Count(errOut, "Try: ") != 1 || !strings.Contains(errOut, "Try: "+brand.Name+" rm box/"+id+"\n") {
			t.Errorf("stderr Try lines wrong:\n%s", errOut)
		}
	})

	t.Run("fork --detach --json preserves id and address in error.data", func(t *testing.T) {
		setupHost(t)
		out, errOut, code := mainRun(t, "fork", "box/app", "--detach", "--json")
		if code != 1 || out != "" {
			t.Fatalf("code=%d (want 1) out=%q err=%q", code, out, errOut)
		}
		if err := schema.Validate("error", []byte(errOut)); err != nil {
			t.Fatalf("fork error JSON failed schema validation: %v\n%s", err, errOut)
		}
		var line schema.ErrorLine
		if err := json.Unmarshal([]byte(errOut), &line); err != nil {
			t.Fatalf("decode fork error line: %v", err)
		}
		var data api.StartFailedData
		if err := json.Unmarshal(line.Error.Data, &data); err != nil || data.ID != id || data.Address != "box/"+id {
			t.Fatalf("fork error.data = %q (%+v, %v), want id=%q address=box/%s", string(line.Error.Data), data, err, id, id)
		}
		if line.Error.Try != brand.Name+" rm box/"+id {
			t.Errorf("fork try = %q, want %q", line.Error.Try, brand.Name+" rm box/"+id)
		}
	})

	t.Run("shell --new --detach --json preserves id and address in error.data", func(t *testing.T) {
		setupHost(t)
		out, errOut, code := mainRun(t, "shell", "box/app", "--new", "--detach", "--json")
		if code != 1 || out != "" {
			t.Fatalf("code=%d (want 1) out=%q err=%q", code, out, errOut)
		}
		if err := schema.Validate("error", []byte(errOut)); err != nil {
			t.Fatalf("shell error JSON failed schema validation: %v\n%s", err, errOut)
		}
		var line schema.ErrorLine
		if err := json.Unmarshal([]byte(errOut), &line); err != nil {
			t.Fatalf("decode shell error line: %v\n%s", err, errOut)
		}
		var data api.StartFailedData
		if err := json.Unmarshal(line.Error.Data, &data); err != nil || data.ID != id || data.Address != "box/"+id {
			t.Fatalf("shell error.data = %q (%+v, %v), want id=%q address=box/%s", string(line.Error.Data), data, err, id, id)
		}
		if line.Error.Try != brand.Name+" rm box/"+id {
			t.Errorf("shell try = %q, want %q", line.Error.Try, brand.Name+" rm box/"+id)
		}
	})

	t.Run("real local host keeps errored record and rm by JSON ID deletes it", func(t *testing.T) {
		th := newTestHost(t)
		// Run a command whose executable file is a non-executable/unrunnable script
		// path that passes host pre-check (contains '/') and fails in Holder.start().
		badBin := t.TempDir() + "/not-runnable"
		// Do not create badBin so Holder.start() fails after manifest is saved.
		out, errOut, code := mainRun(t, "new", "box", "--wall", "none", "--downgrade", "--detach", "--json", "--", badBin)
		if code != 1 || out != "" {
			t.Fatalf("new badBin: code=%d (want 1) out=%q err=%q", code, out, errOut)
		}
		if err := schema.Validate("error", []byte(errOut)); err != nil {
			t.Fatalf("error JSON invalid: %v\n%s", err, errOut)
		}
		var line schema.ErrorLine
		if err := json.Unmarshal([]byte(errOut), &line); err != nil {
			t.Fatalf("decode error line: %v", err)
		}
		var data api.StartFailedData
		if err := json.Unmarshal(line.Error.Data, &data); err != nil {
			t.Fatalf("decode error.data (%q): %v", string(line.Error.Data), err)
		}
		if !api.ValidSessionID(data.ID) || data.Address != "box/"+data.ID {
			t.Fatalf("unexpected error.data = %+v", data)
		}
		if line.Error.Try != brand.Name+" rm "+data.Address {
			t.Errorf("try = %q, want %q", line.Error.Try, brand.Name+" rm "+data.Address)
		}
		// Errored session record stays on the host and is visible in show.
		showJSON := okJSON(t, "show", data.Address, "--json")
		var sess schema.Session
		if err := json.Unmarshal([]byte(showJSON), &sess); err != nil {
			t.Fatalf("decode show json: %v", err)
		}
		if sess.ID != data.ID || sess.State != host.StateErrored {
			t.Fatalf("show session = %+v, want id=%q state=errored", sess, data.ID)
		}
		// Removing by the address from error.data deletes it cleanly.
		_ = okJSON(t, "rm", data.Address, "-y", "--json")
		if strings.Contains(ok(t, "ls"), data.ID) {
			t.Fatalf("errored session %s still listed after rm (home=%s)", data.ID, th.h.Home)
		}
	})
}
