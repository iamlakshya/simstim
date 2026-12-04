package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestCheckImageSaveRoomSnapshot(t *testing.T) {
	t.Run("insufficient_slice_room", func(t *testing.T) {
		err := CheckImageSaveRoomSnapshot(SaveRoomSnapshot{
			SliceLimit:   2 << 30,
			Reserved:     (2 << 30) - (256 << 20),
			MemAvailable: 2 << 30,
			DiskFree:     10 << 30,
		}, SaveConverterMemoryMax, 385<<20, "my-vps")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeNoRoom {
			t.Fatalf("expected image_no_room, got %T: %v", err, err)
		}
		if !strings.Contains(pe.Message, "256 MiB") || !strings.Contains(pe.Message, "512 MiB") {
			t.Errorf("unexpected slice room message: %q", pe.Message)
		}
		if !strings.Contains(pe.Hint, "my-vps") {
			t.Errorf("expected host name in hint: %q", pe.Hint)
		}
	})

	t.Run("insufficient_available_memory", func(t *testing.T) {
		err := CheckImageSaveRoomSnapshot(SaveRoomSnapshot{
			SliceLimit:   4 << 30,
			Reserved:     1 << 30,
			MemAvailable: 200 << 20,
			DiskFree:     10 << 30,
		}, SaveConverterMemoryMax, 0, "my-vps")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeNoRoom {
			t.Fatalf("expected image_no_room, got %T: %v", err, err)
		}
		if !strings.Contains(pe.Message, "200 MiB") {
			t.Errorf("unexpected available memory message: %q", pe.Message)
		}
	})

	t.Run("insufficient_disk_for_base_image", func(t *testing.T) {
		// Base image of 385 MiB needs 2*385 + 128 = 898 MiB.
		err := CheckImageSaveRoomSnapshot(SaveRoomSnapshot{
			SliceLimit:   4 << 30,
			Reserved:     642 << 20,
			MemAvailable: 3 << 30,
			DiskFree:     700 << 20,
		}, SaveConverterMemoryMax, 385<<20, "my-vps")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeNoRoom {
			t.Fatalf("expected image_no_room, got %T: %v", err, err)
		}
		if !strings.Contains(pe.Message, "700 MiB") || !strings.Contains(pe.Message, "898 MiB") {
			t.Errorf("unexpected disk room message: %q", pe.Message)
		}
		if !strings.Contains(pe.Hint, "prune") {
			t.Errorf("expected prune hint: %q", pe.Hint)
		}
	})

	t.Run("sufficient_room_passes", func(t *testing.T) {
		err := CheckImageSaveRoomSnapshot(SaveRoomSnapshot{
			SliceLimit:   2842 << 20,
			Reserved:     642 << 20,
			MemAvailable: 3000 << 20,
			DiskFree:     10 << 30,
		}, SaveConverterMemoryMax, 385<<20, "my-vps")
		if err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})

	t.Run("zero_unknown_metrics_do_not_block", func(t *testing.T) {
		if err := CheckImageSaveRoomSnapshot(SaveRoomSnapshot{}, SaveConverterMemoryMax, 0, ""); err != nil {
			t.Fatalf("expected nil when metrics are unreadable, got %v", err)
		}
	})
}

func TestSaveScopeArgvAndUnit(t *testing.T) {
	unit := SaveScopeUnit("abcdef0123456789")
	if want := brand.Name + "-save-abcdef01.scope"; unit != want {
		t.Fatalf("SaveScopeUnit = %q, want %q", unit, want)
	}
	argv := SaveScopeArgv(unit, 512<<20)
	want := []string{
		"systemd-run", "--user", "--scope", "--quiet", "--collect",
		"--slice=" + brand.Slice,
		"--unit=" + unit,
		"-p", "MemoryMax=536870912",
		"-p", "MemorySwapMax=0",
		"-p", "OOMPolicy=kill",
		"--",
	}
	if !slices.Equal(argv, want) {
		t.Fatalf("SaveScopeArgv =\n  %q\nwant\n  %q", argv, want)
	}

	oldPoll := stopUnitPollTimeout
	stopUnitPollTimeout = 40 * time.Millisecond
	t.Cleanup(func() { stopUnitPollTimeout = oldPoll })
	oldSys := systemctl
	t.Cleanup(func() { systemctl = oldSys })

	// Empty unit is a no-op.
	called := false
	systemctl = func(_ context.Context, _ ...string) ([]byte, error) {
		called = true
		return nil, nil
	}
	if err := StopScope(context.Background(), "  "); err != nil || called {
		t.Fatalf("StopScope(blank) = %v (called=%v), want nil without calling systemctl", err, called)
	}

	// Clean stop unloads on first show check.
	systemctl = func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "show" {
			return []byte("not-found\n"), nil
		}
		return nil, nil
	}
	if err := StopScope(context.Background(), unit); err != nil {
		t.Fatalf("StopScope(clean): %v", err)
	}

	// Scope still loaded after stop escalates to SIGKILL and verifies unload.
	var killed bool
	systemctl = func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "kill" {
			killed = true
			return nil, nil
		}
		if len(args) > 0 && args[0] == "show" {
			if killed {
				return []byte("not-found\n"), nil
			}
			return []byte("loaded\n"), nil
		}
		return nil, nil
	}
	if err := StopScope(context.Background(), unit); err != nil || !killed {
		t.Fatalf("StopScope(escalate) = %v (killed=%v), want nil with SIGKILL escalation", err, killed)
	}

	// Unrecoverable systemctl error surfaces stop_failed instead of succeeding silently.
	systemctl = func(_ context.Context, _ ...string) ([]byte, error) {
		return nil, errors.New("dbus unavailable")
	}
	err := StopScope(context.Background(), unit)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "stop_failed" {
		t.Fatalf("StopScope(dbus error) = %v, want stop_failed", err)
	}
}

func writeFakeMicroVMSession(t *testing.T, id, name string, onConn func(net.Conn)) {
	t.Helper()
	home := t.TempDir()
	rtDir, err := os.MkdirTemp("", "ss-imsv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	m := &Manifest{
		Schema:      1,
		ID:          id,
		Name:        name,
		HostName:    "my-vps",
		CreatedAt:   time.Now().UTC(),
		HostVersion: version.Version,
		Agent:       AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:         "/work",
		Limits:      Limits{MemoryMax: 512 << 20},
		Run:         Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:      Status{State: StateIdle, Since: time.Now().UTC()},
		Wall: &WallRecord{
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
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go onConn(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
}

func sendBridgeRequest(t *testing.T, br *bufio.Reader, bw *proto.Writer, op string, args any) proto.Response {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: op, Args: raw}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.Read(br)
	if err != nil {
		t.Fatalf("read bridge response: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("decode bridge response: %v", err)
	}
	return resp
}

func TestBridgeImageSaveUpFrontNoRoomDoesNotTouchSession(t *testing.T) {
	const id = "brnr2345"
	var imageSaveReqCount atomic.Int32
	writeFakeMicroVMSession(t, id, "tiny-vm", func(c net.Conn) {
		defer c.Close()
		r := bufio.NewReader(c)
		w := proto.NewWriter(c)
		f, err := proto.Read(r)
		if err != nil || f.Type != proto.THello {
			return
		}
		_ = w.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "supervisor",
		})
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type == proto.TRequest {
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) == nil && req.Op == api.OpImageSave {
					imageSaveReqCount.Add(1)
				}
			}
		}
	})

	orig := imageSaveRoomCheck
	imageSaveRoomCheck = func(_ string, _ int64, hostLabel string) error {
		return CheckImageSaveRoomSnapshot(SaveRoomSnapshot{
			SliceLimit:   1 << 30,
			Reserved:     900 << 20,
			MemAvailable: 1 << 30,
			DiskFree:     10 << 30,
		}, SaveConverterMemoryMax, 0, hostLabel)
	}
	t.Cleanup(func() { imageSaveRoomCheck = orig })

	_, br, bw := startBridgePipe(t)
	resp := sendBridgeRequest(t, br, bw, api.OpImageSave, api.ImageSaveArgs{ID: id, Ref: "devtools"})
	if resp.OK || resp.Error == nil {
		t.Fatalf("expected image_no_room error, got %+v", resp)
	}
	if resp.Error.Code != image.CodeNoRoom {
		t.Fatalf("error code = %q, want %q (msg=%q)", resp.Error.Code, image.CodeNoRoom, resp.Error.Message)
	}
	if resp.Error.Hint == "" {
		t.Errorf("expected actionable Try hint, got empty")
	}
	if got := imageSaveReqCount.Load(); got != 0 {
		t.Fatalf("expected bridge to refuse before sending image.save to holder, got %d requests", got)
	}
}

func TestBridgeImageSaveLostHolderLinkMapsToStoppedMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   string
		args any
	}{
		{"image_save", api.OpImageSave, api.ImageSaveArgs{ID: "brlf2345", Ref: "devtools"}},
		{"image_keep", api.OpImageKeep, api.ImageKeepArgs{ID: "brlf2345", SaveID: "abcdef0123456789"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "brlf2345"
			writeFakeMicroVMSession(t, id, "tiny-vm", func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := proto.NewWriter(c)
				f, err := proto.Read(r)
				if err != nil || f.Type != proto.THello {
					return
				}
				_ = w.WriteJSON(proto.THello, proto.Hello{
					Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "supervisor",
				})
				// Wait for the request frame, then drop the socket abruptly
				// (simulating the supervisor dying mid-save).
				_, _ = proto.Read(r)
			})

			orig := imageSaveRoomCheck
			imageSaveRoomCheck = func(string, int64, string) error { return nil }
			t.Cleanup(func() { imageSaveRoomCheck = orig })

			_, br, bw := startBridgePipe(t)
			resp := sendBridgeRequest(t, br, bw, tc.op, tc.args)
			if resp.OK || resp.Error == nil {
				t.Fatalf("expected sandbox_stopped error, got %+v", resp)
			}
			if resp.Error.Code != "sandbox_stopped" {
				t.Errorf("error code = %q, want sandbox_stopped", resp.Error.Code)
			}
			if resp.Error.Message != "the session stopped during the save" {
				t.Errorf("error message = %q, want %q", resp.Error.Message, "the session stopped during the save")
			}
			if strings.Contains(resp.Error.Message, "proto: read a frame") {
				t.Errorf("leaked raw proto frame error: %q", resp.Error.Message)
			}
			if !strings.Contains(resp.Error.Hint, "show my-vps/brlf2345") || !strings.Contains(resp.Error.Hint, "resume my-vps/brlf2345") {
				t.Errorf("expected show + resume with stable session ID in hint, got %q", resp.Error.Hint)
			}
		})
	}
}

func TestDefaultSaveRoomSnapshotSurfacesScanErrorAndFailsClosed(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 16 << 30 }
	t.Cleanup(func() { admitMemoryLimit = origLimit })

	if err := paths.EnsurePrivateDir(paths.SessionDir("badsave2")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest("badsave2"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := DefaultSaveRoomSnapshot(filepath.Join(root, "images"))
	if snap.ScanErr == nil {
		t.Fatal("DefaultSaveRoomSnapshot dropped corrupt manifest scan error, want ScanErr != nil")
	}
	var pe *proto.Error
	if err := CheckImageSaveRoomSnapshot(snap, SaveConverterMemoryMax, 0, "box"); !errors.As(err, &pe) || pe.Code != image.CodeNoRoom {
		t.Fatalf("CheckImageSaveRoomSnapshot(ScanErr) = %v, want image_no_room", err)
	}
}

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
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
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
