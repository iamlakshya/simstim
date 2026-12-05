package cli

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/version"
)

type fakeSaveSupervisor struct {
	mu       sync.Mutex
	changes  []string
	tarBytes []byte
	dropped  []string
	kept     []string
	failKeep bool
	failDrop bool
}

func startFakeMicroVMSupervisor(t *testing.T, id, name string, state *fakeSaveSupervisor) func() {
	t.Helper()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:      1,
		ID:          id,
		Name:        name,
		HostName:    "box",
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:         "/work",
		Term:        host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:         host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:      host.Status{State: host.StateIdle, Since: now},
		Wall: &host.WallRecord{
			Level:          api.LevelMicroVM,
			Driver:         "chv",
			GuestHome:      "/home/agent",
			WorkspaceGuest: "/work",
		},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	sock := paths.Socket(id)
	if err := paths.EnsurePrivateDir(filepath.Dir(sock)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen fake supervisor %s: %v", sock, err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSaveConn(c, state)
		}
	}()

	return func() {
		_ = ln.Close()
		<-done
		_ = os.Remove(sock)
		_ = os.RemoveAll(paths.SessionDir(id))
	}
}

func serveFakeSaveConn(c net.Conn, st *fakeSaveSupervisor) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := proto.NewWriter(c)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return
	}
	_ = w.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "supervisor",
		Features: []string{api.FeatureImageSave},
	})
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		if f.Type == proto.TPing {
			_ = w.Write(proto.TPong, f.Payload)
			continue
		}
		if f.Type != proto.TRequest {
			continue
		}
		var req proto.Request
		if json.Unmarshal(f.Payload, &req) != nil {
			return
		}
		switch req.Op {
		case api.OpImageSave:
			var a api.ImageSaveArgs
			_ = json.Unmarshal(req.Args, &a)
			st.mu.Lock()
			changes := append([]string(nil), st.changes...)
			tarBytes := append([]byte(nil), st.tarBytes...)
			st.mu.Unlock()
			secrets := make(map[string]string, len(a.Secrets))
			for k, v := range a.Secrets {
				secrets[k] = string(v)
			}
			store := host.ImageStore()
			saveID := image.NewSaveID()
			stageDir, err := store.IncomingDir(saveID)
			if err != nil {
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: "image_save_failed", Message: err.Error()}})
				continue
			}
			meta, err := image.StageSaveFromTar(bytes.NewReader(tarBytes), stageDir, saveID, image.SaveStageConfig{
				Ref:        a.Ref,
				Arch:       runtime.GOARCH,
				Changes:    changes,
				GuestHome:  "/home/agent",
				Secrets:    secrets,
				SkipRootfs: false,
			})
			if err != nil {
				pe := &proto.Error{Code: "image_save_failed", Message: err.Error()}
				if ie, ok := image.AsError(err); ok {
					pe = &proto.Error{Code: ie.Code, Message: ie.Message, Hint: ie.Hint}
				}
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: pe})
				continue
			}
			raw, _ := json.Marshal(api.ImageSaveResult{
				SaveID:  saveID,
				Ref:     meta.Ref,
				Size:    meta.Size,
				Flagged: meta.Flagged,
				Skipped: meta.Skipped,
			})
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
		case api.OpImageKeep:
			var a api.ImageKeepArgs
			_ = json.Unmarshal(req.Args, &a)
			st.mu.Lock()
			failKeep := st.failKeep
			st.mu.Unlock()
			if failKeep {
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: "image_save_failed", Message: "keep boom"}})
				continue
			}
			rec, _, err := host.ImageStore().KeepSaved(a.SaveID)
			if err != nil {
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: "image_save_failed", Message: err.Error()}})
				continue
			}
			st.mu.Lock()
			st.kept = append(st.kept, a.SaveID)
			st.mu.Unlock()
			raw, _ := json.Marshal(rec)
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
		case api.OpImageDrop:
			var a api.ImageDropArgs
			_ = json.Unmarshal(req.Args, &a)
			st.mu.Lock()
			failDrop := st.failDrop
			st.mu.Unlock()
			if failDrop {
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: "image_drop_error", Message: "drop boom"}})
				continue
			}
			_ = host.ImageStore().DropSaved(a.SaveID)
			st.mu.Lock()
			st.dropped = append(st.dropped, a.SaveID)
			st.mu.Unlock()
			raw, _ := json.Marshal(api.OKResult{OK: true})
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
		}
	}
}

func makeCLISaveTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dirs := map[string]bool{}
	for name, body := range files {
		for dir := filepath.ToSlash(filepath.Dir(name)); dir != "." && dir != "/"; dir = filepath.ToSlash(filepath.Dir(dir)) {
			if !dirs[dir] {
				dirs[dir] = true
				_ = tw.WriteHeader(&tar.Header{Name: dir + "/", Typeflag: tar.TypeDir, Mode: 0o755, Format: tar.FormatPAX})
			}
		}
		mode := int64(0o644)
		if strings.Contains(name, "/bin/") {
			mode = 0o755
		}
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body)), Format: tar.FormatPAX})
		_, _ = io.WriteString(tw, body)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestImageSaveCLIWorkflow(t *testing.T) {
	newTestHost(t)
	t.Cleanup(func() { _ = image.RemoveTree(paths.ImagesDir()) })

	// Add a second host to verify image_elsewhere on another host.
	hosts, err := client.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	hosts = append(hosts, client.Host{Name: "other", SSH: "dev@other", Trusted: true})
	if err := client.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}

	// Non-microvm session fails with image_wall.
	procID := host.NewID()
	procM := &host.Manifest{
		Schema: 1, ID: procID, Name: "proc-sess", HostName: "box",
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work",
		Status: host.Status{State: host.StateIdle, Since: time.Now().UTC()},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := procM.Save(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(paths.SessionDir(procID)) }()
	_, _, err = runApart(t, "image", "save", "box/proc-sess", "devtools")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != image.CodeWall {
		t.Fatalf("expected image_wall on process session, got %T: %v", err, err)
	}

	// Stopped microvm session fails with sandbox_stopped.
	stopID := host.NewID()
	stopM := &host.Manifest{
		Schema: 1, ID: stopID, Name: "stopped-vm", HostName: "box",
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work",
		Status: host.Status{State: host.StateStopped, Since: time.Now().UTC()},
		Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}
	if err := stopM.Save(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(paths.SessionDir(stopID)) }()
	_, _, err = runApart(t, "image", "save", "box/stopped-vm", "devtools")
	if !errors.As(err, &ue) || ue.Code != "sandbox_stopped" {
		t.Fatalf("expected sandbox_stopped on stopped microvm, got %T: %v", err, err)
	}

	// Running microvm session with flagged change (/etc/profile.d/tools.sh).
	vmID := host.NewID()
	state := &fakeSaveSupervisor{
		changes: []string{"/etc/myapp.conf", "/etc/profile.d/tools.sh"},
		tarBytes: makeCLISaveTar(t, map[string]string{
			"etc/myapp.conf":         "hello=1\n",
			"etc/profile.d/tools.sh": "export TOOL=1\n",
			"home/agent/.ssh/id_rsa": "must-be-dropped",
		}),
	}
	stopSup := startFakeMicroVMSupervisor(t, vmID, "setup-vm", state)
	defer stopSup()

	// Without --allow-flagged (non-interactive): refuses with image_flagged and drops stage.
	_, _, err = runApart(t, "image", "save", "box/setup-vm", "devtools")
	if !errors.As(err, &ue) || ue.Code != image.CodeFlagged || ue.Kind != client.KindRefused {
		t.Fatalf("expected image_flagged (KindRefused), got %T: %v", err, err)
	}
	if !strings.Contains(ue.Msg, "/etc/profile.d/tools.sh") || !strings.Contains(ue.Hint, "--allow-flagged") {
		t.Errorf("unexpected image_flagged error: msg=%q hint=%q", ue.Msg, ue.Hint)
	}
	state.mu.Lock()
	droppedCount := len(state.dropped)
	state.mu.Unlock()
	if droppedCount != 1 {
		t.Fatalf("expected droppedCount = 1 after refused flagged save, got %d", droppedCount)
	}

	// With --allow-flagged --json: saves image, validates schema, pins in images.lock with host_id = "box".
	saveJSON := okJSON(t, "image", "save", "box/setup-vm", "devtools", "--allow-flagged", "--json")
	if err := schema.Validate("image_save", []byte(saveJSON)); err != nil {
		t.Fatalf("image save --json failed schema validation: %v\n%s", err, saveJSON)
	}
	var saved schema.ImageSaveResult
	if err := json.Unmarshal([]byte(saveJSON), &saved); err != nil {
		t.Fatalf("decode image save json: %v", err)
	}
	if saved.Ref != "devtools" || saved.Host != "box" || saved.Session != vmID || saved.Digest == "" || saved.RootHash == "" {
		t.Fatalf("unexpected saved result: %+v", saved)
	}
	if len(saved.Flagged) != 1 || saved.Flagged[0].Path != "/etc/profile.d/tools.sh" {
		t.Fatalf("expected flagged path in json output: %+v", saved.Flagged)
	}

	// images.lock records host_id = "box" and single platform root hash.
	lf, err := image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	entry, found := lf.Find("devtools")
	if !found || entry.HostID != "box" || entry.Digest != saved.Digest || len(entry.Platforms) != 1 || entry.Platforms[0].RootHash != saved.RootHash {
		t.Fatalf("unexpected images.lock entry: %+v", entry)
	}

	// image ls marks saved image as "(made on box)" in human output and made_on="box" in JSON.
	lsOut := ok(t, "image", "ls", "box")
	if !strings.Contains(lsOut, "devtools") || !strings.Contains(lsOut, "(made on box)") {
		t.Errorf("image ls missing made-on marker:\n%s", lsOut)
	}
	lsJSON := okJSON(t, "image", "ls", "box", "--json")
	var listed []schema.ImageRecord
	if err := json.Unmarshal([]byte(lsJSON), &listed); err != nil {
		t.Fatalf("decode image ls json: %v", err)
	}
	if len(listed) != 1 || !listed[0].Saved || listed[0].MadeOn != "box" {
		t.Fatalf("image ls --json missing saved/made_on: %+v", listed)
	}

	// show annotates saved image with "(made on box)".
	origin := client.DefaultStore().LoadSavedImageIndex().Origin("devtools", saved.Digest)
	showLine := showSandbox(&api.WallInfo{Level: api.LevelMicroVM, Image: "devtools", ImageDigest: saved.Digest}, origin)
	if !strings.Contains(showLine, "image devtools (made on box)") {
		t.Errorf("showSandbox = %q, want image devtools (made on box)", showLine)
	}

	// Saving again with the same name on box without --replace fails with image_exists.
	_, _, err = runApart(t, "image", "save", "box/setup-vm", "devtools", "--allow-flagged")
	if !errors.As(err, &ue) || ue.Code != image.CodeExists {
		t.Fatalf("expected image_exists without --replace, got %T: %v", err, err)
	}

	// Saving again with --replace succeeds and updates the pin.
	state.mu.Lock()
	state.changes = []string{"/etc/myapp.conf"}
	state.tarBytes = makeCLISaveTar(t, map[string]string{"etc/myapp.conf": "hello=2\n"})
	state.mu.Unlock()
	replaceJSON := okJSON(t, "image", "save", "box/setup-vm", "devtools", "--replace", "--json")
	var replaced schema.ImageSaveResult
	if err := json.Unmarshal([]byte(replaceJSON), &replaced); err != nil {
		t.Fatalf("decode replace json: %v", err)
	}
	if replaced.Digest == saved.Digest {
		t.Errorf("expected replaced image to have new digest, still %s", replaced.Digest)
	}

	// Using devtools (by name or by its pinned digest) on another host fails with image_elsewhere (KindRefused).
	for _, query := range []string{"devtools", replaced.Digest} {
		_, _, err = client.ResolvePinnedImageForHost(query, "other")
		if !errors.As(err, &ue) || ue.Code != image.CodeElsewhere || ue.Kind != client.KindRefused {
			t.Fatalf("expected image_elsewhere on other host for %q, got %T: %v", query, err, err)
		}
		if !strings.Contains(ue.Msg, "devtools was made on box") {
			t.Errorf("unexpected image_elsewhere msg for %q: %q", query, ue.Msg)
		}
	}
	gotDigest, gotRoot, err := client.ResolvePinnedImageForHost("devtools", "box")
	if err != nil || gotDigest != replaced.Digest || gotRoot != replaced.RootHash {
		t.Fatalf("ResolvePinnedImageForHost(box) = (%q, %q, %v), want (%q, %q, nil)", gotDigest, gotRoot, err, replaced.Digest, replaced.RootHash)
	}

	// EnsurePinnedImageForStart (used by new/run with P4.5 image_policy) boots a
	// host-saved image on its originating host without touching any OCI registry
	// or Sigstore policy, and refuses it on any other host with image_elsewhere.
	policySettings := client.Settings{}
	policySettings.Sandbox.ImagePolicy.Identity = "https://github.com/acme/images/.github/workflows/build.yml@refs/tags/v1.0.0"
	policySettings.Sandbox.ImagePolicy.Issuer = "https://token.actions.githubusercontent.com"
	pin, err := client.EnsurePinnedImageForStart(context.Background(), policySettings, "devtools", "box", runtime.GOARCH)
	if err != nil {
		t.Fatalf("EnsurePinnedImageForStart(box, devtools) under image_policy: %v", err)
	}
	var startArgs client.NewArgs
	pin.ApplyToNewArgs(&startArgs)
	if startArgs.Image != "devtools" || startArgs.ImageDigest != replaced.Digest || startArgs.ImageRootHash != replaced.RootHash {
		t.Fatalf("ApplyToNewArgs for saved image = %+v, want ref=devtools digest=%s root=%s", startArgs, replaced.Digest, replaced.RootHash)
	}
	for _, query := range []string{"devtools", replaced.Digest} {
		_, err = client.EnsurePinnedImageForStart(context.Background(), policySettings, query, "other", runtime.GOARCH)
		if !errors.As(err, &ue) || ue.Code != image.CodeElsewhere || ue.Kind != client.KindRefused {
			t.Fatalf("EnsurePinnedImageForStart(other, %q) = %T %v, want image_elsewhere", query, err, err)
		}
	}

	// Removing the older replaced digest (saved.Digest) keeps the active pin
	// pointing at replaced.Digest and omits dropped_pins in --json output.
	rmOldJSON := okJSON(t, "image", "rm", saved.Digest, "box", "--json")
	if err := schema.Validate("image", []byte(rmOldJSON)); err != nil {
		t.Fatalf("image rm old --json failed schema validation: %v\n%s", err, rmOldJSON)
	}
	var rmOld schema.ImageRecord
	if err := json.Unmarshal([]byte(rmOldJSON), &rmOld); err != nil {
		t.Fatalf("decode rm old json: %v", err)
	}
	if len(rmOld.DroppedPins) != 0 {
		t.Fatalf("removing superseded digest dropped active pin: %+v", rmOld.DroppedPins)
	}
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := lf.Find("devtools"); !ok || e.Digest != replaced.Digest {
		t.Fatalf("active devtools pin changed after removing old digest: %+v, ok=%v", e, ok)
	}

	// While a session references replaced.Digest, image rm fails with image_in_use
	// and MUST keep the devtools pin in images.lock.
	refSessID := host.NewID()
	refM := &host.Manifest{
		Schema: 1, ID: refSessID, Name: "using-saved",
		Image: &host.ManifestImage{PlatformDigest: replaced.Digest, Digest: replaced.Digest},
	}
	if err := refM.Save(); err != nil {
		t.Fatal(err)
	}
	fails(t, "using-saved", "image", "rm", replaced.Digest, "box")
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf.Find("devtools"); !ok {
		t.Fatal("failed image rm (image_in_use) dropped devtools pin from images.lock")
	}
	_ = os.RemoveAll(paths.SessionDir(refSessID))

	// Removing replaced.Digest on box drops the devtools pin from images.lock and
	// reports dropped_pins=["devtools"] in valid --json output.
	rmJSON := okJSON(t, "image", "rm", replaced.Digest, "box", "--json")
	if err := schema.Validate("image", []byte(rmJSON)); err != nil {
		t.Fatalf("image rm --json failed schema validation: %v\n%s", err, rmJSON)
	}
	var rmRec schema.ImageRecord
	if err := json.Unmarshal([]byte(rmJSON), &rmRec); err != nil {
		t.Fatalf("decode rm json: %v", err)
	}
	if !rmRec.Saved || rmRec.MadeOn != "box" || len(rmRec.DroppedPins) != 1 || rmRec.DroppedPins[0] != "devtools" {
		t.Fatalf("unexpected image rm --json record: %+v", rmRec)
	}
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf.Find("devtools"); ok {
		t.Fatalf("devtools pin stayed in images.lock after image rm: %+v", lf)
	}

	// Save again, then remove in text mode: reports the dropped pin and removes it.
	save2JSON := okJSON(t, "image", "save", "box/setup-vm", "devtools-text", "--json")
	var saved2 schema.ImageSaveResult
	if err := json.Unmarshal([]byte(save2JSON), &saved2); err != nil {
		t.Fatalf("decode save2 json: %v", err)
	}
	rmSaid := okSaid(t, "image", "rm", saved2.Digest, "box")
	if !strings.Contains(rmSaid, "dropped pin devtools-text from images.lock") {
		t.Errorf("image rm text output did not mention dropped pin: %q", rmSaid)
	}
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf.Find("devtools-text"); ok {
		t.Fatalf("devtools-text pin stayed in images.lock after text image rm: %+v", lf)
	}

	// Save another image on box, then pin the same digest under a different host_id
	// ("other") and also as a pulled OCI ref (empty host_id). Removing the image
	// from box drops ONLY box's pin, keeping both the other-host pin and OCI pin.
	save3JSON := okJSON(t, "image", "save", "box/setup-vm", "box-only", "--json")
	var saved3 schema.ImageSaveResult
	if err := json.Unmarshal([]byte(save3JSON), &saved3); err != nil {
		t.Fatalf("decode save3 json: %v", err)
	}
	if _, err := image.PinSaved(client.ImagesLockPath(), "other-saved", saved3.Digest, "other", image.LockPlatform{
		Arch: saved3.Arch, Digest: saved3.Digest, RootHash: saved3.RootHash, DataBlocks: saved3.DataBlocks, RootFrom: "other",
	}, false); err != nil {
		t.Fatalf("PinSaved(other): %v", err)
	}
	if _, _, _, err := image.Pin(client.ImagesLockPath(), "ghcr.io/acme/oci:1", saved3.Digest, "box", false); err != nil {
		t.Fatalf("Pin(OCI): %v", err)
	}
	rm3JSON := okJSON(t, "image", "rm", saved3.Digest, "box", "--json")
	var rm3 schema.ImageRecord
	if err := json.Unmarshal([]byte(rm3JSON), &rm3); err != nil {
		t.Fatalf("decode rm3 json: %v", err)
	}
	if len(rm3.DroppedPins) != 1 || rm3.DroppedPins[0] != "box-only" {
		t.Fatalf("rm3.DroppedPins = %v, want [box-only]", rm3.DroppedPins)
	}
	lf, err = image.LoadLock(client.ImagesLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf.Find("box-only"); ok {
		t.Errorf("box-only pin stayed after image rm on box")
	}
	if _, ok := lf.Find("other-saved"); !ok {
		t.Errorf("other-saved pin (belonging to host other) was unexpectedly dropped")
	}
	if _, ok := lf.Find("ghcr.io/acme/oci:1"); !ok {
		t.Errorf("pulled OCI pin was unexpectedly dropped")
	}

	// If a saved-image pin remains in images.lock for box while its stored image
	// is gone from box, starting a session explains that it was removed and cannot
	// be pulled, with a Try: hint to save it again or drop the pin.
	staleDigest := "sha256:" + strings.Repeat("9", 64)
	if _, err := image.PinSaved(client.ImagesLockPath(), "stale-saved", staleDigest, "box", image.LockPlatform{
		Arch: runtime.GOARCH, Digest: staleDigest, RootHash: strings.Repeat("8", 64), DataBlocks: 64, RootFrom: "box",
	}, false); err != nil {
		t.Fatalf("PinSaved(stale-saved): %v", err)
	}
	_, _, err = runApart(t, "new", "box", "--wall", "process", "--image", "stale-saved", "--detach")
	if !errors.As(err, &ue) || ue.Code != "image_missing" || ue.Kind != client.KindFailed {
		t.Fatalf("start with removed saved image = %T %v, want image_missing (KindFailed)", err, err)
	}
	if !strings.Contains(ue.Msg, "saved image stale-saved was removed from box") || !strings.Contains(ue.Msg, "cannot be pulled") {
		t.Errorf("unexpected missing saved image msg: %q", ue.Msg)
	}
	if !strings.Contains(ue.Hint, "image save box/<session> stale-saved --replace") || !strings.Contains(ue.Hint, client.ImagesLockPath()) {
		t.Errorf("unexpected missing saved image hint: %q", ue.Hint)
	}
}

func TestEnrichImageSaveErrors(t *testing.T) {
	t.Run("image_no_room_replaces_host_placeholder", func(t *testing.T) {
		in := &client.UserError{
			Code: image.CodeNoRoom,
			Msg:  "this host has 128 MiB of memory room left for sessions, and saving an image needs 512 MiB",
			Hint: "Stop another session on <host> with `" + brand.Name + " stop`, then save again.",
		}
		got := enrichImageSaveError(in, "my-vps", "setup-vm")
		var ue *client.UserError
		if !errors.As(got, &ue) || ue.Code != image.CodeNoRoom {
			t.Fatalf("got %T: %v", got, got)
		}
		if !strings.Contains(ue.Hint, "my-vps") || strings.Contains(ue.Hint, "<host>") {
			t.Errorf("expected host placeholder replaced, got %q", ue.Hint)
		}
	})

	t.Run("stopped_during_save_enriches_show_and_resume", func(t *testing.T) {
		in := &client.UserError{
			Code: "sandbox_stopped",
			Msg:  "the session stopped during the save",
			Hint: "Check why.",
		}
		got := enrichImageSaveError(in, "my-vps", "setup-vm")
		var ue *client.UserError
		if !errors.As(got, &ue) || ue.Code != "sandbox_stopped" {
			t.Fatalf("got %T: %v", got, got)
		}
		if !strings.Contains(ue.Hint, "show my-vps/setup-vm") || !strings.Contains(ue.Hint, "resume my-vps/setup-vm") {
			t.Errorf("expected show + resume hint, got %q", ue.Hint)
		}
	})

	t.Run("legacy_proto_eof_maps_to_stopped_during_save", func(t *testing.T) {
		in := &client.UserError{
			Code: "error",
			Msg:  "proto: read a frame: EOF",
		}
		got := enrichImageSaveError(in, "my-vps", "setup-vm")
		var ue *client.UserError
		if !errors.As(got, &ue) || ue.Code != "sandbox_stopped" {
			t.Fatalf("got %T: %v", got, got)
		}
		if ue.Msg != "the session stopped during the save" {
			t.Errorf("msg = %q, want 'the session stopped during the save'", ue.Msg)
		}
		if !strings.Contains(ue.Hint, "show my-vps/setup-vm") || !strings.Contains(ue.Hint, "resume my-vps/setup-vm") {
			t.Errorf("expected show + resume hint, got %q", ue.Hint)
		}
	})
}

func TestImageSaveDropsStageOnKeepFailureAndReportsDropError(t *testing.T) {
	newTestHost(t)
	t.Cleanup(func() { _ = image.RemoveTree(paths.ImagesDir()) })

	sid := host.NewID()
	st := &fakeSaveSupervisor{
		changes:  []string{"opt/tools/hello.txt"},
		tarBytes: makeCLISaveTar(t, map[string]string{"opt/tools/hello.txt": "hello\n"}),
		failKeep: true,
	}
	stopSup := startFakeMicroVMSupervisor(t, sid, "save-keep-fail", st)
	defer stopSup()

	// When KeepSavedImage fails, deferred cleanup drops the staged image.
	_, errOut, err := runApart(t, "image", "save", "box/save-keep-fail", "keep-fail")
	if err == nil || !strings.Contains(err.Error(), "keep boom") {
		t.Fatalf("image save with failing keep = %v, want keep boom", err)
	}
	st.mu.Lock()
	droppedCount := len(st.dropped)
	st.mu.Unlock()
	if droppedCount != 1 {
		t.Fatalf("dropped stages = %d, want 1 after KeepSavedImage failure", droppedCount)
	}
	if strings.Contains(errOut, "could not discard staged image") {
		t.Fatalf("unexpected drop warning on clean drop:\n%s", errOut)
	}

	// When DropSavedImage also fails, stderr surfaces a warning (and valid JSON warning in --json mode).
	st.mu.Lock()
	st.failDrop = true
	st.mu.Unlock()
	_, errOut, err = runApart(t, "image", "save", "box/save-keep-fail", "drop-fail")
	if err == nil || !strings.Contains(err.Error(), "keep boom") {
		t.Fatalf("image save with failing keep+drop = %v, want keep boom", err)
	}
	if !strings.Contains(errOut, "could not discard staged image") || !strings.Contains(errOut, "drop boom") {
		t.Fatalf("expected drop failure warning on stderr, got:\n%s", errOut)
	}

	_, jsonErrOut, err := runApart(t, "image", "save", "box/save-keep-fail", "drop-fail-json", "--json")
	if err == nil {
		t.Fatal("expected error in --json mode")
	}
	var warnLine schema.WarningLine
	if uerr := json.Unmarshal([]byte(strings.TrimSpace(jsonErrOut)), &warnLine); uerr != nil {
		t.Fatalf("expected JSON warning line on stderr, got %q (%v)", jsonErrOut, uerr)
	}
	if warnLine.Warning.Code != "image_drop_failed" || !strings.Contains(warnLine.Warning.Message, "drop boom") {
		t.Fatalf("unexpected warning line: %+v", warnLine)
	}
}
