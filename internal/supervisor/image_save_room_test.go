package supervisor_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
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

type customSaveGuestHooks struct {
	onChanges func(sb *fakeSandbox, w *proto.Writer, req proto.Request)
	onLayer   func(sb *fakeSandbox, st *link.Stream)
}

func startCustomImageSaveSupervisor(t *testing.T, id string, hooks customSaveGuestHooks, opt supervisor.Options) func() {
	t.Helper()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:      1,
		ID:          id,
		Name:        "tiny-vm",
		HostName:    "my-vps",
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:         "/work",
		Env:         []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/agent"},
		Term:        host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:      host.Limits{MemoryMax: 512 << 20},
		Run:         host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:      host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          api.LevelMicroVM,
			Driver:         chv.DriverName,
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
							if hooks.onChanges != nil {
								hooks.onChanges(sb, w, req)
							} else {
								res, _ := json.Marshal(guest.ChangesResp{})
								_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
							}
						case "stop":
							_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
							_ = sb.Kill()
							return
						}
					}
				}(st)
			case link.KindLayer:
				if hooks.onLayer != nil {
					go hooks.onLayer(sb, st)
				} else {
					_ = st.Close()
				}
			default:
				_ = st.Close()
			}
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- runTestSupervisor(id, sb, opt)
	}()
	waitForkSock(t, paths.Socket(id))
	cleanup := func() {
		_, _ = host.HolderRequest(id, api.OpStop, nil, 5*time.Second)
		_ = sb.Kill()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			t.Error("supervisor did not exit")
		}
		// RunWith ran in-process, so the manifest recorded os.Getpid() as
		// HolderPID; remove the session dir after RunWith exits so hosttest
		// cleanup does not try to Reap the test process itself.
		_ = os.RemoveAll(paths.SessionDir(id))
	}
	return cleanup
}

func TestSupervisorImageSaveRefusesUpFrontBeforeTouchingGuest(t *testing.T) {
	cases := []struct {
		name string
		snap host.SaveRoomSnapshot
	}{
		{
			name: "low_slice_memory",
			snap: host.SaveRoomSnapshot{
				SliceLimit:   1 << 30,
				Reserved:     800 << 20,
				MemAvailable: 2 << 30,
				DiskFree:     10 << 30,
			},
		},
		{
			name: "low_disk_space",
			snap: host.SaveRoomSnapshot{
				SliceLimit:   4 << 30,
				Reserved:     642 << 20,
				MemAvailable: 3 << 30,
				DiskFree:     200 << 20,
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosttest.New(t)
			storeDir := paths.ImagesDir()
			t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

			var changesCalls, layerOpens atomic.Int32
			id := "imnr234" + string(rune('a'+i))
			cleanup := startCustomImageSaveSupervisor(t, id, customSaveGuestHooks{
				onChanges: func(_ *fakeSandbox, w *proto.Writer, req proto.Request) {
					changesCalls.Add(1)
					res, _ := json.Marshal(guest.ChangesResp{})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				},
				onLayer: func(_ *fakeSandbox, st *link.Stream) {
					layerOpens.Add(1)
					_ = st.Close()
				},
			}, supervisor.Options{
				InProcessSaveConverter: true,
				ImageStoreDir:          storeDir,
				SaveRoomCheck: func(_ string, baseBytes int64, hostLabel string) error {
					return host.CheckImageSaveRoomSnapshot(tc.snap, host.SaveConverterMemoryMax, baseBytes, hostLabel)
				},
			})
			defer cleanup()

			_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"}, 10*time.Second)
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != image.CodeNoRoom {
				t.Fatalf("expected image_no_room, got %T: %v", err, err)
			}
			if pe.Hint == "" {
				t.Errorf("expected actionable Try hint, got empty")
			}
			if changesCalls.Load() != 0 || layerOpens.Load() != 0 {
				t.Fatalf("guest was touched despite up-front refusal: changes=%d layers=%d", changesCalls.Load(), layerOpens.Load())
			}
			// The session must remain alive and responsive.
			if _, err := host.HolderRequest(id, "info", nil, 5*time.Second); err != nil {
				t.Fatalf("session stopped after up-front refusal: %v", err)
			}
		})
	}
}

func TestSupervisorImageSaveLostLinkMapsToStoppedMessage(t *testing.T) {
	t.Run("during_changes", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		id := "imlc2345"
		cleanup := startCustomImageSaveSupervisor(t, id, customSaveGuestHooks{
			onChanges: func(sb *fakeSandbox, _ *proto.Writer, _ proto.Request) {
				_ = sb.Kill()
			},
		}, supervisor.Options{
			InProcessSaveConverter: true,
			ImageStoreDir:          storeDir,
			SaveRoomCheck:          func(string, int64, string) error { return nil },
		})
		defer cleanup()

		_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"}, 10*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) {
			t.Fatalf("expected structured proto.Error, got %T: %v", err, err)
		}
		if pe.Code != "sandbox_stopped" || pe.Message != "the session stopped during the save" {
			t.Fatalf("got code=%q msg=%q, want sandbox_stopped / 'the session stopped during the save'", pe.Code, pe.Message)
		}
		if !strings.Contains(pe.Hint, "show my-vps/tiny-vm") || !strings.Contains(pe.Hint, "resume my-vps/tiny-vm") {
			t.Errorf("expected show + resume hint, got %q", pe.Hint)
		}
	})

	t.Run("mid_layer_stream", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		// Build a truncated tar header promising 4096 bytes, then write only 16 bytes
		// and kill the sandbox to simulate the microvm stopping mid-save.
		var partial bytes.Buffer
		tw := tar.NewWriter(&partial)
		if err := tw.WriteHeader(&tar.Header{
			Name:     "etc/big.bin",
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     4096,
			Format:   tar.FormatPAX,
		}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(tw, "0123456789abcdef")

		id := "imll2345"
		cleanup := startCustomImageSaveSupervisor(t, id, customSaveGuestHooks{
			onLayer: func(sb *fakeSandbox, st *link.Stream) {
				_, _ = st.Write(partial.Bytes())
				time.Sleep(25 * time.Millisecond)
				_ = sb.Kill()
			},
		}, supervisor.Options{
			InProcessSaveConverter: true,
			ImageStoreDir:          storeDir,
			SaveRoomCheck:          func(string, int64, string) error { return nil },
		})
		defer cleanup()

		_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"}, 10*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) {
			t.Fatalf("expected structured proto.Error, got %T: %v", err, err)
		}
		if pe.Code != "sandbox_stopped" || pe.Message != "the session stopped during the save" {
			t.Fatalf("got code=%q msg=%q, want sandbox_stopped / 'the session stopped during the save'", pe.Code, pe.Message)
		}
		if !strings.Contains(pe.Hint, "show my-vps/tiny-vm") || !strings.Contains(pe.Hint, "resume my-vps/tiny-vm") {
			t.Errorf("expected show + resume hint, got %q", pe.Hint)
		}
		if entries, _ := os.ReadDir(filepath.Join(storeDir, "incoming")); len(entries) != 0 {
			t.Errorf("expected empty incoming dir after mid-stream stop, got %d entries", len(entries))
		}
	})
}

func setupFakeSaveSystemd(t *testing.T, systemctlBody, systemdRunBody string) {
	t.Helper()
	rtDir := os.Getenv("XDG_RUNTIME_DIR")
	if rtDir == "" {
		t.Fatal("XDG_RUNTIME_DIR not set by hosttest.New")
	}
	sockDir := filepath.Join(rtDir, "systemd")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sockDir, "private"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	for name, body := range map[string]string{
		"systemctl":   systemctlBody,
		"systemd-run": systemdRunBody,
	} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestSupervisorImageSaveConverterScopeAndOOMIsolation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("converter scope runs on Linux")
	}
	helperBin := filepath.Join(t.TempDir(), "host-helper")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", helperBin, "../../cmd/host")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build host helper: %v\n%s", err, string(out))
	}

	t.Run("runs_in_capped_sibling_scope", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		argsLog := filepath.Join(t.TempDir(), "systemd-run.log")
		setupFakeSaveSystemd(t,
			"if [ \"$1\" = \"--user\" ] && [ \"$2\" = \"is-system-running\" ]; then echo running; exit 0; fi\nexit 0\n",
			"printf '%s\\n' \"$*\" >> "+argsLog+"\n"+
				"while [ $# -gt 0 ]; do\n"+
				"  if [ \"$1\" = \"--\" ]; then shift; break; fi\n"+
				"  shift\n"+
				"done\n"+
				"exec \"$@\"\n",
		)

		layerTar := buildTestLayerTar(t, []testTarItem{
			{name: "etc", typeflag: tar.TypeDir},
			{name: "etc/scoped.txt", body: "scoped-ok\n"},
		})
		id := "imsc2345"
		cleanup := startImageSaveSupervisor(t, id, api.LevelMicroVM, chv.DriverName,
			[]string{"/etc/scoped.txt"},
			layerTar,
			supervisor.Options{
				ConverterExe:           helperBin,
				InProcessSaveConverter: false,
				ImageStoreDir:          storeDir,
				SaveConverterMemoryMax: 256 << 20,
				SaveRoomCheck:          func(string, int64, string) error { return nil },
			},
		)
		defer cleanup()

		rawStage, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "scoped"}, 60*time.Second)
		if err != nil {
			t.Fatalf("scoped image.save: %v", err)
		}
		var stage api.ImageSaveResult
		if err := json.Unmarshal(rawStage, &stage); err != nil {
			t.Fatalf("decode stage: %v", err)
		}
		if stage.SaveID == "" || stage.Size <= 0 {
			t.Fatalf("unexpected stage result: %+v", stage)
		}
		loggedBytes, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatalf("read systemd-run log: %v", err)
		}
		logged := string(loggedBytes)
		for _, want := range []string{
			"--user --scope --quiet --collect",
			"--slice=" + brand.Slice,
			"--unit=" + brand.Name + "-save-" + stage.SaveID[:8] + ".scope",
			"-p MemoryMax=268435456",
			"-p MemorySwapMax=0",
			"-p OOMPolicy=kill",
		} {
			if !strings.Contains(logged, want) {
				t.Errorf("systemd-run args missing %q:\n%s", want, logged)
			}
		}
	})

	t.Run("converter_oom_returns_no_room_and_session_keeps_running", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		setupFakeSaveSystemd(t,
			"if [ \"$1\" = \"--user\" ] && [ \"$2\" = \"is-system-running\" ]; then echo running; exit 0; fi\nexit 0\n",
			"exit 137\n",
		)

		layerTar := buildTestLayerTar(t, []testTarItem{
			{name: "etc", typeflag: tar.TypeDir},
			{name: "etc/oom.txt", body: "oom-test\n"},
		})
		id := "imom2345"
		cleanup := startImageSaveSupervisor(t, id, api.LevelMicroVM, chv.DriverName,
			[]string{"/etc/oom.txt"},
			layerTar,
			supervisor.Options{
				ConverterExe:           helperBin,
				InProcessSaveConverter: false,
				ImageStoreDir:          storeDir,
				SaveConverterMemoryMax: 64 << 20,
				SaveRoomCheck:          func(string, int64, string) error { return nil },
			},
		)
		defer cleanup()

		_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "oom-img"}, 30*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeNoRoom {
			t.Fatalf("expected image_no_room on converter OOM kill, got %T: %v", err, err)
		}
		if !strings.Contains(pe.Message, "ran out of memory") || !strings.Contains(pe.Message, "still running") {
			t.Errorf("unexpected converter OOM message: %q", pe.Message)
		}
		if entries, _ := os.ReadDir(filepath.Join(storeDir, "incoming")); len(entries) != 0 {
			t.Errorf("expected empty incoming dir after converter OOM, got %d entries", len(entries))
		}
		// Session must keep running after the converter scope is OOM-killed.
		if _, err := host.HolderRequest(id, "info", nil, 5*time.Second); err != nil {
			t.Fatalf("session stopped after converter OOM: %v", err)
		}
	})

	t.Run("fails_closed_when_systemd_probe_fails", func(t *testing.T) {
		hosttest.New(t)
		storeDir := paths.ImagesDir()
		t.Cleanup(func() { _ = image.RemoveTree(storeDir) })

		setupFakeSaveSystemd(t,
			"echo maintenance\nexit 1\n",
			"exit 99\n",
		)

		layerTar := buildTestLayerTar(t, []testTarItem{
			{name: "etc", typeflag: tar.TypeDir},
			{name: "etc/a.txt", body: "a\n"},
		})
		id := "imfc2345"
		cleanup := startImageSaveSupervisor(t, id, api.LevelMicroVM, chv.DriverName,
			[]string{"/etc/a.txt"},
			layerTar,
			supervisor.Options{
				ConverterExe:           helperBin,
				InProcessSaveConverter: false,
				ImageStoreDir:          storeDir,
				SaveRoomCheck:          func(string, int64, string) error { return nil },
			},
		)
		defer cleanup()

		_, err := host.HolderRequest(id, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "closed"}, 15*time.Second)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "image_save_failed" {
			t.Fatalf("expected fail-closed image_save_failed, got %T: %v", err, err)
		}
		if !strings.Contains(pe.Message, "systemd user manager") || !strings.Contains(pe.Hint, "host doctor") {
			t.Errorf("unexpected fail-closed error: msg=%q hint=%q", pe.Message, pe.Hint)
		}
	})
}
