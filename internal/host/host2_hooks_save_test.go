package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestShellQuotePreventsCommandInjection verifies Agy #16 and Codex #1.
func TestShellQuotePreventsCommandInjection(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "''"},
		{"/usr/local/bin/helper", "/usr/local/bin/helper"},
		{"safe\nprintf\tINJECTED\n", "'safe\nprintf\tINJECTED\n'"},
		{"foo#bar", "'foo#bar'"},
		{"~user/bin", "'~user/bin'"},
		{"a=b", "'a=b'"},
		{"it's here", `'it'\''s here'`},
	}
	for _, tc := range cases {
		if got := shellQuote(tc.in); got != tc.want {
			t.Errorf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Execute a real /bin/sh -c command with newline/tab payload to prove no injection occurs.
	payload := "safe\nprintf\tINJECTED\n"
	out, err := exec.Command("/bin/sh", "-c", "printf '%s' "+shellQuote(payload)).CombinedOutput()
	if err != nil {
		t.Fatalf("sh -c failed: %v\n%s", err, out)
	}
	if string(out) != payload {
		t.Fatalf("sh output = %q, want verbatim payload %q", out, payload)
	}
}

// TestCodexHookCapturesThreadIDViaAgentTable verifies Agy #16 and Codex #3.
func TestCodexHookCapturesThreadIDViaAgentTable(t *testing.T) {
	const uuid7 = "0199a3f1-7c2e-7d4b-9a5e-3f1c2b4d5e6f"
	h := &Holder{
		m: &Manifest{
			ID:    "cdxh2345",
			Agent: AgentInfo{Kind: "codex"},
		},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		hookBusy: true,
	}

	h.applyHook(HookEvent{
		Event:   "codex-notify",
		Payload: json.RawMessage(`{"type":"agent-turn-complete","thread-id":"` + uuid7 + `"}`),
	})
	if h.hookBusy {
		t.Fatal("hookBusy remained true after agent-turn-complete")
	}
	if !h.hookSeen {
		t.Fatal("hookSeen not set after codex-notify")
	}
	if h.m.Agent.AgentSessionID != uuid7 || h.m.Agent.IDSource != "hook" {
		t.Fatalf("AgentSessionID/IDSource = (%q, %q), want (%q, hook)", h.m.Agent.AgentSessionID, h.m.Agent.IDSource, uuid7)
	}

	// Invalid thread-id must be rejected by agent.CheckID while keeping existing valid ID.
	h.applyHook(HookEvent{
		Event:   "codex-notify",
		Payload: json.RawMessage(`{"type":"agent-turn-complete","thread-id":"--dangerously-bypass"}`),
	})
	if h.m.Agent.AgentSessionID != uuid7 {
		t.Fatalf("invalid thread-id overwrote AgentSessionID: got %q", h.m.Agent.AgentSessionID)
	}
}

// TestImageSaveHintsUseBrandPruneAndQuotedStableID verifies Agy #17 and Codex #22.
func TestImageSaveHintsUseBrandPruneAndQuotedStableID(t *testing.T) {
	// 1. Disk shortfall hint uses `<brand> prune`, never `<brand>-host prune`.
	err := CheckImageSaveRoomSnapshot(SaveRoomSnapshot{
		SliceLimit:   4 << 30,
		Reserved:     642 << 20,
		MemAvailable: 3 << 30,
		DiskFree:     700 << 20,
	}, SaveConverterMemoryMax, 385<<20, "my-vps")
	var pe *proto.Error
	if !errors.As(err, &pe) {
		t.Fatalf("expected proto.Error, got %v", err)
	}
	if strings.Contains(pe.Hint, brand.Name+"-host") {
		t.Fatalf("hint leaked internal host binary name: %q", pe.Hint)
	}
	if !strings.Contains(pe.Hint, "`"+brand.Name+" prune`") {
		t.Fatalf("hint missing `%s prune`: %q", brand.Name, pe.Hint)
	}

	// 2. Stopped session and lost-link hints use stable session ID and quote unsafe hosts.
	home := testhome.TempDir(t, "imsvh-")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	const id = "imsv2345"
	m := &Manifest{
		Schema:   1,
		ID:       id,
		Name:     "work; id",
		HostName: "my host; id",
		Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}
	if err := os.MkdirAll(paths.SessionDir(id), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	_, err = checkImageSaveSession(id)
	if !errors.As(err, &pe) || pe.Code != "sandbox_stopped" {
		t.Fatalf("checkImageSaveSession = %v, want sandbox_stopped", err)
	}
	if strings.Contains(pe.Hint, "work; id") {
		t.Fatalf("stopped hint interpolated unsafe session name: %q", pe.Hint)
	}
	wantTarget := "'my host; id/" + id + "'"
	if !strings.Contains(pe.Hint, wantTarget) {
		t.Fatalf("stopped hint = %q, want quoted stable target %q", pe.Hint, wantTarget)
	}

	lostErr := imageSaveHolderError(m, io.EOF)
	if !errors.As(lostErr, &pe) {
		t.Fatalf("imageSaveHolderError(EOF) = %v, want proto.Error", lostErr)
	}
	if strings.Contains(pe.Hint, "work; id") || !strings.Contains(pe.Hint, wantTarget) {
		t.Fatalf("lost-link hint = %q, want quoted stable target %q without session name", pe.Hint, wantTarget)
	}

	// 3. handleImageSave/Keep/Drop reject malformed JSON via b.decodeArgs.
	for _, op := range []string{api.OpImageSave, api.OpImageKeep, api.OpImageDrop} {
		var buf bytes.Buffer
		b := &bridge{w: proto.NewWriter(&buf)}
		req := proto.Request{ID: 7, Op: op, Args: json.RawMessage(`{bad`)}
		switch op {
		case api.OpImageSave:
			b.handleImageSave(req)
		case api.OpImageKeep:
			b.handleImageKeep(req)
		case api.OpImageDrop:
			b.handleImageDrop(req)
		}
		if !strings.Contains(buf.String(), `"bad_request"`) {
			t.Fatalf("%s did not return bad_request on invalid JSON: %s", op, buf.String())
		}
	}
}
