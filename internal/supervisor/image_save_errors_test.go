package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCollectSaveSentinelsPropagatesEgressError(t *testing.T) {
	c1, c2 := net.Pipe()
	go func() {
		sess := link.New(c2, link.Guest, link.Options{})
		defer sess.Close()
		ctl, err := sess.Accept(context.Background())
		if err != nil {
			return
		}
		defer ctl.Close()
		r := bufio.NewReader(ctl)
		w := proto.NewWriter(ctl)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "init":
				res, _ := json.Marshal(egress.InitResult{CACertPEM: "stub-ca"})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "sentinels":
				_ = w.WriteJSON(proto.TResponse, proto.Response{
					ID:    req.ID,
					Error: &proto.Error{Code: "internal", Message: "sentinel store unavailable"},
				})
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	egClient, err := egress.NewClient(ctx, c1, egress.StartArgs{}, nil)
	if err != nil {
		t.Fatalf("egress.NewClient: %v", err)
	}
	defer egClient.Close()

	s := &Supervisor{egress: egClient}
	got, err := s.collectSaveSentinels(ctx)
	if err == nil {
		t.Fatalf("collectSaveSentinels returned (%v, nil), want error", got)
	}
	if len(got) != 0 {
		t.Fatalf("expected nil/empty sentinel map on error, got %v", got)
	}
}

func callHandleImageSaveForTest(t *testing.T, s *Supervisor, args api.ImageSaveArgs) proto.Response {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	var buf bytes.Buffer
	w := proto.NewWriter(&buf)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleImageSave(w, proto.Request{ID: 1, Op: api.OpImageSave, Args: raw})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleImageSave blocked unexpectedly")
	}
	frame, err := proto.Read(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("read response frame: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(frame.Payload, &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	return resp
}

func TestHandleImageSaveRejectsConcurrentAndStoppedWithoutBlocking(t *testing.T) {
	newSup := func() *Supervisor {
		return &Supervisor{
			id:     "imbusy01",
			doneCh: make(chan struct{}),
			m: &host.Manifest{
				ID:       "imbusy01",
				Name:     "tiny-vm",
				HostName: "my-vps",
				Wall:     &host.WallRecord{Level: api.LevelMicroVM},
			},
		}
	}

	t.Run("busy_when_save_already_running", func(t *testing.T) {
		s := newSup()
		s.saveImageMu.Lock()
		defer s.saveImageMu.Unlock()

		resp := callHandleImageSaveForTest(t, s, api.ImageSaveArgs{
			ID:      s.id,
			Ref:     "devtools",
			Secrets: map[string]api.Secret{"API_KEY": "sk-test"},
		})
		if resp.OK || resp.Error == nil || resp.Error.Code != "busy" {
			t.Fatalf("resp = %+v, want error code busy", resp)
		}
	})

	t.Run("stopped_when_busy_and_done_closed", func(t *testing.T) {
		s := newSup()
		s.saveImageMu.Lock()
		defer s.saveImageMu.Unlock()
		close(s.doneCh)

		resp := callHandleImageSaveForTest(t, s, api.ImageSaveArgs{ID: s.id, Ref: "devtools"})
		if resp.OK || resp.Error == nil || resp.Error.Code != "sandbox_stopped" {
			t.Fatalf("resp = %+v, want error code sandbox_stopped", resp)
		}
	})

	t.Run("stopped_rechecked_after_trylock", func(t *testing.T) {
		s := newSup()
		close(s.doneCh)

		resp := callHandleImageSaveForTest(t, s, api.ImageSaveArgs{ID: s.id, Ref: "devtools"})
		if resp.OK || resp.Error == nil || resp.Error.Code != "sandbox_stopped" {
			t.Fatalf("resp = %+v, want error code sandbox_stopped", resp)
		}
	})
}

func TestCollectSaveSecretsFailsClosedOnHostSubscriptionError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := &Supervisor{
		m: &host.Manifest{
			ID:    "imsec001",
			Agent: host.AgentInfo{Kind: "codex"},
			Wall:  &host.WallRecord{Level: api.LevelMicroVM, SubscriptionAuth: "host"},
		},
	}
	got, err := s.collectSaveSecrets(map[string]api.Secret{"OPENAI_API_KEY": "sk-secret"})
	if err == nil {
		t.Fatalf("collectSaveSecrets returned (%v, nil), want error when host subscription auth file is unreadable", got)
	}
	if len(got) != 0 {
		t.Fatalf("expected nil/empty secret map on error, got %v", got)
	}

	s.m.Wall.SubscriptionAuth = ""
	got, err = s.collectSaveSecrets(map[string]api.Secret{"OPENAI_API_KEY": "sk-secret"})
	if err != nil {
		t.Fatalf("collectSaveSecrets without host subscription auth returned error: %v", err)
	}
	if got["OPENAI_API_KEY"] != "sk-secret" {
		t.Fatalf("got client secret %q, want sk-secret", got["OPENAI_API_KEY"])
	}
}

func TestImageSaveHintsSanitizeAndQuoteTargets(t *testing.T) {
	if got := hostPlaceholder("my-vps"); got != "my-vps" {
		t.Errorf("hostPlaceholder(my-vps) = %q, want my-vps", got)
	}
	for _, bad := range []string{"", "-flag", "bad;rm", "host name", "host:22"} {
		if got := hostPlaceholder(bad); got != "<host>" {
			t.Errorf("hostPlaceholder(%q) = %q, want <host>", bad, got)
		}
	}

	cases := []struct {
		host, label, id, want string
	}{
		{"my-vps", "tiny-vm", "id01", "my-vps/tiny-vm"},
		{"my-vps", "bad;name", "id01", "my-vps/id01"},
		{"my-vps", "-evil", "id01", "my-vps/id01"},
		{"my-vps", "two words", "id01", "my-vps/id01"},
		{"my-vps", "two words", "", "'my-vps/two words'"},
		{"bad;host", "tiny-vm", "id01", "<host>/tiny-vm"},
		{"bad;host", "two words", "", "<host>/'two words'"},
		{"", "", "", "<host>/<session>"},
	}
	for _, tc := range cases {
		if got := imageSaveTargetArg(tc.host, tc.label, tc.id); got != tc.want {
			t.Errorf("imageSaveTargetArg(%q, %q, %q) = %q, want %q", tc.host, tc.label, tc.id, got, tc.want)
		}
	}

	t.Run("non_microvm_hint_is_imperative_sentence_and_omits_unsafe_host", func(t *testing.T) {
		s := &Supervisor{
			id:     "imwall01",
			doneCh: make(chan struct{}),
			m: &host.Manifest{
				ID:       "imwall01",
				Name:     "dev",
				HostName: "bad;host",
				Wall:     &host.WallRecord{Level: api.LevelProcess},
			},
		}
		resp := callHandleImageSaveForTest(t, s, api.ImageSaveArgs{ID: s.id, Ref: "devtools"})
		if resp.OK || resp.Error == nil || resp.Error.Code != image.CodeWall {
			t.Fatalf("resp = %+v, want %s", resp, image.CodeWall)
		}
		wantHint := "Start a microvm session with " + brand.Name + " new <host> --wall microvm, set it up there, then save."
		if resp.Error.Hint != wantHint {
			t.Fatalf("hint = %q, want %q", resp.Error.Hint, wantHint)
		}
	})

	t.Run("stopped_hint_falls_back_to_id_for_unsafe_session_name", func(t *testing.T) {
		s := &Supervisor{
			id:     "imstop01",
			ended:  true,
			doneCh: make(chan struct{}),
			m: &host.Manifest{
				ID:       "imstop01",
				Name:     "bad;rm -rf /",
				HostName: "my-vps",
				Wall:     &host.WallRecord{Level: api.LevelMicroVM},
			},
		}
		resp := callHandleImageSaveForTest(t, s, api.ImageSaveArgs{ID: s.id, Ref: "devtools"})
		if resp.OK || resp.Error == nil || resp.Error.Code != "sandbox_stopped" {
			t.Fatalf("resp = %+v, want sandbox_stopped", resp)
		}
		wantHint := brand.Name + " resume my-vps/imstop01"
		if resp.Error.Hint != wantHint {
			t.Fatalf("hint = %q, want %q", resp.Error.Hint, wantHint)
		}
		if strings.Contains(resp.Error.Hint, ";") {
			t.Fatalf("unsafe character leaked into hint: %q", resp.Error.Hint)
		}
	})
}

type saveUnlockCheckWriter struct {
	s          *Supervisor
	buf        bytes.Buffer
	wrote      bool
	lockFree   bool
	saveActive int
}

func (w *saveUnlockCheckWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.wrote = true
		if w.s.saveImageMu.TryLock() {
			w.lockFree = true
			w.s.saveImageMu.Unlock()
		}
		w.s.mu.Lock()
		w.saveActive = w.s.saveActive
		w.s.mu.Unlock()
	}
	return w.buf.Write(p)
}

func TestImageSaveHandlersUnlockBeforeWritingResponse(t *testing.T) {
	storeDir := t.TempDir()
	s := &Supervisor{
		id:     "imlock01",
		doneCh: make(chan struct{}),
		m: &host.Manifest{
			ID:       "imlock01",
			Name:     "save-box",
			HostName: "my-vps",
			Wall:     &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
		},
		opt: Options{
			ImageStoreDir: storeDir,
			SaveRoomCheck: func(string, int64, string) error {
				return errors.New("insufficient disk space")
			},
		},
	}

	assertUnlocked := func(t *testing.T, name string, wantActiveDuringWrite int, run func(w *proto.Writer)) proto.Response {
		t.Helper()
		cw := &saveUnlockCheckWriter{s: s}
		run(proto.NewWriter(cw))
		if !cw.wrote {
			t.Fatalf("%s did not write a response", name)
		}
		if !cw.lockFree {
			t.Fatalf("%s held saveImageMu while writing response", name)
		}
		if cw.saveActive != wantActiveDuringWrite {
			t.Fatalf("%s saw saveActive=%d while writing response, want %d", name, cw.saveActive, wantActiveDuringWrite)
		}
		s.mu.Lock()
		afterActive := s.saveActive
		s.mu.Unlock()
		if afterActive != 0 {
			t.Fatalf("%s left saveActive=%d after returning, want 0", name, afterActive)
		}
		frame, err := proto.Read(bufio.NewReader(&cw.buf))
		if err != nil {
			t.Fatalf("%s read response frame: %v", name, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(frame.Payload, &resp); err != nil {
			t.Fatalf("%s unmarshal response: %v", name, err)
		}
		return resp
	}

	t.Run("image_save_error_after_acquiring_lock", func(t *testing.T) {
		raw, _ := json.Marshal(api.ImageSaveArgs{ID: s.id, Ref: "devtools"})
		resp := assertUnlocked(t, "handleImageSave", 1, func(w *proto.Writer) {
			s.handleImageSave(w, proto.Request{ID: 1, Op: api.OpImageSave, Args: raw})
		})
		if resp.OK || resp.Error == nil {
			t.Fatalf("handleImageSave resp = %+v, want error", resp)
		}
	})

	t.Run("image_keep_error", func(t *testing.T) {
		raw, _ := json.Marshal(api.ImageKeepArgs{ID: s.id, SaveID: "missing-save-id"})
		resp := assertUnlocked(t, "handleImageKeep(error)", 0, func(w *proto.Writer) {
			s.handleImageKeep(w, proto.Request{ID: 2, Op: api.OpImageKeep, Args: raw})
		})
		if resp.OK || resp.Error == nil {
			t.Fatalf("handleImageKeep(error) resp = %+v, want error", resp)
		}
	})

	t.Run("image_drop_error_and_success", func(t *testing.T) {
		rawMissing, _ := json.Marshal(api.ImageDropArgs{ID: s.id, SaveID: "missing-save-id"})
		resp := assertUnlocked(t, "handleImageDrop(error)", 0, func(w *proto.Writer) {
			s.handleImageDrop(w, proto.Request{ID: 3, Op: api.OpImageDrop, Args: rawMissing})
		})
		if resp.OK || resp.Error == nil {
			t.Fatalf("handleImageDrop(error) resp = %+v, want error", resp)
		}

		store := s.imageStore()
		saveID := image.NewSaveID()
		stageDir, err := store.IncomingDir(saveID)
		if err != nil {
			t.Fatalf("IncomingDir: %v", err)
		}
		if err := paths.EnsurePrivateDir(stageDir); err != nil {
			t.Fatalf("EnsurePrivateDir: %v", err)
		}
		rawOK, _ := json.Marshal(api.ImageDropArgs{ID: s.id, SaveID: saveID})
		respOK := assertUnlocked(t, "handleImageDrop(ok)", 0, func(w *proto.Writer) {
			s.handleImageDrop(w, proto.Request{ID: 4, Op: api.OpImageDrop, Args: rawOK})
		})
		if !respOK.OK {
			t.Fatalf("handleImageDrop(ok) resp = %+v, want OK", respOK)
		}
	})
}
