package supervisor_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

type testTarItem struct {
	name     string
	typeflag byte
	mode     int64
	body     string
}

func buildTestLayerTar(t *testing.T, items []testTarItem) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := it.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     it.name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(it.body)),
			Format:   tar.FormatPAX,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", it.name, err)
		}
		if tf == tar.TypeReg && len(it.body) > 0 {
			if _, err := io.WriteString(tw, it.body); err != nil {
				t.Fatalf("write tar body %s: %v", it.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func startImageSaveSupervisor(t *testing.T, id, level, driver string, changes []string, tarBytes []byte, opt supervisor.Options) func() {
	t.Helper()
	return startImageSaveSupervisorWithLayer(t, id, level, driver, changes, func(ls *link.Stream) {
		defer ls.Close()
		_, _ = ls.Write(tarBytes)
	}, opt)
}

func startImageSaveSupervisorWithLayer(t *testing.T, id, level, driver string, changes []string, onLayer func(*link.Stream), opt supervisor.Options) func() {
	t.Helper()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:      1,
		ID:          id,
		Name:        "save-box",
		HostName:    "devbox",
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:         "/work",
		Env:         []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/agent"},
		Term:        host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:      host.Limits{MemoryMax: 1 << 30},
		Run:         host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:      host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          level,
			Driver:         driver,
			Version:        "test",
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

	sb := newFakeSandbox(t)
	go func() {
		sess := link.New(sb.guestConn, link.Guest, link.Options{})
		defer sess.Close()
		for {
			st, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			switch st.Kind() {
			case link.KindCtl:
				go func(ctl *link.Stream) {
					defer ctl.Close()
					r := bufio.NewReader(ctl)
					w := proto.NewWriter(ctl)
					for {
						f, err := proto.Read(r)
						if err != nil {
							return
						}
						if f.Type != proto.TRequest {
							continue
						}
						var req proto.Request
						if json.Unmarshal(f.Payload, &req) != nil {
							continue
						}
						switch req.Op {
						case "start":
							res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
							_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
						case "changes":
							res, _ := json.Marshal(guest.ChangesResp{Paths: changes})
							_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
						case "stop":
							_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
							_ = sb.Kill()
							return
						}
					}
				}(st)
			case link.KindLayer:
				go onLayer(st)
			default:
				_ = st.Close()
			}
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- supervisor.RunWith(id, sb, opt)
	}()
	waitForkSock(t, paths.Socket(id))
	cleanup := func() {
		_, _ = host.HolderRequest(id, api.OpStop, nil, 5*time.Second)
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			t.Error("supervisor did not exit")
		}
	}
	return cleanup
}

func TestSupervisorImageSaveKeepDropAndAudit(t *testing.T) {
	hosttest.New(t)
	storeDir := paths.ImagesDir()
	t.Cleanup(func() { _ = image.RemoveTree(storeDir) })
	id := "imsv2345"

	// Rogue guest sends excluded LoginFiles, decoy path and /work in the layer stream.
	layerTar := buildTestLayerTar(t, []testTarItem{
		{name: "etc", typeflag: tar.TypeDir},
		{name: "etc/myapp.conf", body: "ok=1\n"},
		{name: "etc/decoy-creds.txt", body: "decoy-file-contents"},
		{name: "usr", typeflag: tar.TypeDir},
		{name: "usr/local", typeflag: tar.TypeDir},
		{name: "usr/local/bin", typeflag: tar.TypeDir},
		{name: "usr/local/bin/mytool", mode: 0o755, body: "#!/bin/sh\necho ok\n"},
		{name: "home", typeflag: tar.TypeDir},
		{name: "home/agent", typeflag: tar.TypeDir, mode: 0o700},
		{name: "home/agent/.codex", typeflag: tar.TypeDir, mode: 0o700},
		{name: "home/agent/.codex/auth.json", mode: 0o600, body: `{"tokens":{"access_token":"live-token"}}`},
		{name: "work", typeflag: tar.TypeDir},
		{name: "work/notes.txt", body: "workspace-only"},
	})

	cleanup := startImageSaveSupervisor(t, id, api.LevelMicroVM, chv.DriverName,
		[]string{"/etc/myapp.conf", "/usr/local/bin/mytool"},
		layerTar,
		supervisor.Options{
			InProcessSaveConverter: true,
			ImageStoreDir:          storeDir,
			DecoyPaths:             []string{"/etc/decoy-creds.txt"},
			DecoyValues:            map[string]string{"decoy_aws": "decoy-secret-9999"},
			Sentinels:              map[string]string{"gateway_sentinel": "snt_test_sentinel_value"},
		},
	)
	defer cleanup()

	// 1. Stage + drop leaves nothing in images/incoming/.
	rawStage, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"}, 30*time.Second)
	if err != nil {
		t.Fatalf("image.save: %v", err)
	}
	var stage api.ImageSaveResult
	if err := json.Unmarshal(rawStage, &stage); err != nil {
		t.Fatalf("decode stage: %v", err)
	}
	if stage.SaveID == "" || stage.Size <= 0 {
		t.Fatalf("unexpected stage result: %+v", stage)
	}
	if len(stage.Flagged) != 1 || stage.Flagged[0].Path != "/usr/local/bin/mytool" {
		t.Fatalf("unexpected flagged list: %+v", stage.Flagged)
	}
	if len(stage.Skipped) < 3 {
		t.Fatalf("expected rogue LoginFiles, decoy and /work in Skipped: %+v", stage.Skipped)
	}

	if _, err := host.HolderRequest(id, api.OpImageDrop, api.ImageDropArgs{ID: id, SaveID: stage.SaveID}, 10*time.Second); err != nil {
		t.Fatalf("image.drop: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(storeDir, "incoming")); len(entries) != 0 {
		t.Fatalf("expected empty incoming dir after drop, got %d entries", len(entries))
	}

	// 2. Stage + keep installs into store, keeps excluded files out, and writes image_save audit entry.
	rawStage2, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"}, 30*time.Second)
	if err != nil {
		t.Fatalf("image.save 2: %v", err)
	}
	var stage2 api.ImageSaveResult
	_ = json.Unmarshal(rawStage2, &stage2)

	rawKeep, err := host.HolderRequest(id, api.OpImageKeep, api.ImageKeepArgs{ID: id, SaveID: stage2.SaveID}, 30*time.Second)
	if err != nil {
		t.Fatalf("image.keep: %v", err)
	}
	var rec api.ImageRecord
	if err := json.Unmarshal(rawKeep, &rec); err != nil {
		t.Fatalf("decode keep: %v", err)
	}
	if !rec.Saved || rec.Ref != "devtools" || rec.Digest == "" || rec.RootHash == "" {
		t.Fatalf("unexpected kept ImageRecord: %+v", rec)
	}
	hexDigest, err := image.ParseSHA256(rec.PlatformDigest)
	if err != nil {
		t.Fatal(err)
	}
	rfDir := image.NewStore(storeDir).RootfsPath(hexDigest)
	for _, gone := range []string{"home/agent/.codex/auth.json", "etc/decoy-creds.txt", "work/notes.txt"} {
		if _, err := os.Lstat(filepath.Join(rfDir, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("excluded file %s leaked into saved rootfs: err=%v", gone, err)
		}
	}

	auditBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"event":"image_save"`) || !strings.Contains(string(auditBytes), "ref=devtools") || !strings.Contains(string(auditBytes), "digest="+rec.Digest) {
		t.Errorf("audit log missing image_save entry:\n%s", string(auditBytes))
	}
}

func TestSupervisorImageSaveBlocksSecretSentinelAndDecoyValue(t *testing.T) {
	cases := []struct {
		name      string
		fileBody  string
		secrets   map[string]api.Secret
		sentinels map[string]string
		decoys    map[string]string
		wantName  string
		rawVal    string
	}{
		{
			name:     "raw_secret",
			fileBody: "key=sk-live-secret-abcdef123456\n",
			secrets:  map[string]api.Secret{"ANTHROPIC_API_KEY": "sk-live-secret-abcdef123456"},
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   "sk-live-secret-abcdef123456",
		},
		{
			name:     "base64_offset_1_secret",
			fileBody: base64.StdEncoding.EncodeToString([]byte("Xsk-live-secret-abcdef123456Y")),
			secrets:  map[string]api.Secret{"ANTHROPIC_API_KEY": "sk-live-secret-abcdef123456"},
			wantName: "ANTHROPIC_API_KEY",
			rawVal:   "sk-live-secret-abcdef123456",
		},
		{
			name:      "sentinel_in_guest_file",
			fileBody:  "bearer snt_gateway_opaque_sentinel_98765\n",
			sentinels: map[string]string{"gateway_sentinel": "snt_gateway_opaque_sentinel_98765"},
			wantName:  "gateway_sentinel",
			rawVal:    "snt_gateway_opaque_sentinel_98765",
		},
		{
			name:     "decoy_copied_elsewhere",
			fileBody: "copied decoy_value_token_7777777\n",
			decoys:   map[string]string{"decoy_aws": "decoy_value_token_7777777"},
			wantName: "decoy_aws",
			rawVal:   "decoy_value_token_7777777",
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosttest.New(t)
			storeDir := paths.ImagesDir()
			id := "imsc234" + string(rune('a'+i))
			layerTar := buildTestLayerTar(t, []testTarItem{
				{name: "etc", typeflag: tar.TypeDir},
				{name: "etc/app.conf", body: tc.fileBody},
			})
			cleanup := startImageSaveSupervisor(t, id, api.LevelMicroVM, chv.DriverName,
				[]string{"/etc/app.conf"},
				layerTar,
				supervisor.Options{
					InProcessSaveConverter: true,
					ImageStoreDir:          storeDir,
					Sentinels:              tc.sentinels,
					DecoyValues:            tc.decoys,
				},
			)
			defer cleanup()

			_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{
				ID:      id,
				Ref:     "leaked",
				Secrets: tc.secrets,
			}, 30*time.Second)
			if err == nil {
				t.Fatalf("expected image_secret error, got nil")
			}
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != image.CodeSecret {
				t.Fatalf("expected proto.Error{Code:%s}, got %T: %v", image.CodeSecret, err, err)
			}
			if !strings.Contains(pe.Message, "/etc/app.conf") || !strings.Contains(pe.Message, tc.wantName) {
				t.Errorf("error message %q must name /etc/app.conf and %q", pe.Message, tc.wantName)
			}
			if strings.Contains(pe.Message, tc.rawVal) || strings.Contains(pe.Hint, tc.rawVal) {
				t.Errorf("error leaked secret value in %q / %q", pe.Message, pe.Hint)
			}
			if entries, _ := os.ReadDir(filepath.Join(storeDir, "incoming")); len(entries) != 0 {
				t.Errorf("expected incoming dir to be empty after image_secret, got %d entries", len(entries))
			}
		})
	}
}

func TestSupervisorImageSaveRefusesNonMicroVM(t *testing.T) {
	hosttest.New(t)
	id := "impw2345"
	layerTar := buildTestLayerTar(t, []testTarItem{{name: "etc", typeflag: tar.TypeDir}})
	cleanup := startImageSaveSupervisor(t, id, api.LevelProcess, "process", nil, layerTar, supervisor.Options{
		InProcessSaveConverter: true,
	})
	defer cleanup()

	_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"}, 10*time.Second)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != image.CodeWall {
		t.Fatalf("expected image_wall on process sandbox, got %T: %v", err, err)
	}
}

func TestSupervisorImageSaveJailedConverter(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("converter jail runs on Linux")
	}
	helperBin := filepath.Join(t.TempDir(), "host-helper")
	build := exec.Command("go", "build", "-o", helperBin, "../../cmd/host")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build host helper for jailed converter test: %v\n%s", err, string(out))
	}
	t.Run("saves_and_filters", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		id := "imjl2345"
		layerTar := buildTestLayerTar(t, []testTarItem{
			{name: "etc", typeflag: tar.TypeDir},
			{name: "etc/hello.txt", body: "jailed-ok\n"},
			{name: "home", typeflag: tar.TypeDir},
			{name: "home/agent", typeflag: tar.TypeDir, mode: 0o700},
			{name: "home/agent/.ssh", typeflag: tar.TypeDir, mode: 0o700},
			{name: "home/agent/.ssh/id_rsa", mode: 0o600, body: "must-be-dropped"},
		})

		cleanup := startImageSaveSupervisor(t, id, api.LevelMicroVM, chv.DriverName,
			[]string{"/etc/hello.txt"},
			layerTar,
			supervisor.Options{
				ConverterExe:           helperBin,
				InProcessSaveConverter: false,
				ImageStoreDir:          storeDir,
			},
		)
		defer cleanup()

		rawStage, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "jailed"}, 60*time.Second)
		if err != nil {
			t.Fatalf("jailed image.save: %v", err)
		}
		var stage api.ImageSaveResult
		if err := json.Unmarshal(rawStage, &stage); err != nil {
			t.Fatalf("decode jailed stage: %v", err)
		}
		if stage.SaveID == "" || stage.Size <= 0 || len(stage.Skipped) == 0 {
			t.Fatalf("unexpected jailed stage result: %+v", stage)
		}
		rawKeep, err := host.HolderRequest(id, api.OpImageKeep, api.ImageKeepArgs{ID: id, SaveID: stage.SaveID}, 30*time.Second)
		if err != nil {
			t.Fatalf("jailed image.keep: %v", err)
		}
		var rec api.ImageRecord
		if err := json.Unmarshal(rawKeep, &rec); err != nil {
			t.Fatalf("decode jailed keep: %v", err)
		}
		if !rec.Saved || rec.Ref != "jailed" || rec.RootHash == "" {
			t.Fatalf("unexpected jailed ImageRecord: %+v", rec)
		}
	})

	t.Run("stalling_guest_aborts_promptly", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		const secretVal = "sk-live-stalling-secret-987654321"
		var partial bytes.Buffer
		tw := tar.NewWriter(&partial)
		body := "token=" + secretVal + "\n"
		if err := tw.WriteHeader(&tar.Header{
			Name:     "etc/leaked.conf",
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
			Format:   tar.FormatPAX,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatal(err)
		}
		if err := tw.Flush(); err != nil {
			t.Fatal(err)
		}
		// Deliberately do NOT close tw or the layer stream: simulate a hostile
		// guest stalling KindLayer open after triggering an early abort.
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		id := "imst2345"
		cleanup := startImageSaveSupervisorWithLayer(t, id, api.LevelMicroVM, chv.DriverName,
			[]string{"/etc/leaked.conf"},
			func(ls *link.Stream) {
				defer ls.Close()
				_, _ = ls.Write(partial.Bytes())
				select {
				case <-release:
				case <-time.After(15 * time.Second):
				}
			},
			supervisor.Options{
				ConverterExe:           helperBin,
				InProcessSaveConverter: false,
				ImageStoreDir:          storeDir,
			},
		)
		defer cleanup()

		start := time.Now()
		_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{
			ID:      id,
			Ref:     "stalled",
			Secrets: map[string]api.Secret{"API_KEY": secretVal},
		}, 10*time.Second)
		elapsed := time.Since(start)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeSecret {
			t.Fatalf("expected image_secret after %v, got %T: %v", elapsed, err, err)
		}
		if strings.Contains(pe.Message, secretVal) || strings.Contains(pe.Hint, secretVal) {
			t.Errorf("error leaked secret value in %q / %q", pe.Message, pe.Hint)
		}
		if entries, _ := os.ReadDir(filepath.Join(storeDir, "incoming")); len(entries) != 0 {
			t.Errorf("expected incoming dir to be empty after abort, got %d entries", len(entries))
		}
	})
}
