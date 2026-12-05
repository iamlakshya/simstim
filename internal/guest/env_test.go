package guest

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
)

func TestApplyGuestWallMeta(t *testing.T) {
	const img = "docker.io/library/buildpack-deps:trixie-scm"

	for _, tc := range []struct {
		name      string
		req       StartReq
		opts      RunOptions
		wantLevel string
		wantImage string
	}{
		{
			name:      "explicit microvm with image",
			req:       StartReq{WallLevel: api.LevelMicroVM, ImageRef: img},
			opts:      RunOptions{MicroVM: true},
			wantLevel: api.LevelMicroVM,
			wantImage: img,
		},
		{
			name:      "explicit process with image",
			req:       StartReq{WallLevel: api.LevelProcess, ImageRef: img},
			opts:      RunOptions{},
			wantLevel: api.LevelProcess,
			wantImage: img,
		},
		{
			name:      "explicit gvisor with saved image",
			req:       StartReq{WallLevel: api.LevelGVisor, ImageRef: "devtools"},
			opts:      RunOptions{},
			wantLevel: api.LevelGVisor,
			wantImage: "devtools",
		},
		{
			name:      "fallback from microvm opts",
			req:       StartReq{ImageRef: img},
			opts:      RunOptions{MicroVM: true},
			wantLevel: api.LevelMicroVM,
			wantImage: img,
		},
		{
			name:      "fallback from process opts",
			req:       StartReq{ImageRef: img},
			opts:      RunOptions{},
			wantLevel: api.LevelProcess,
			wantImage: img,
		},
		{
			name:      "unwalled wall-none stays unwalled",
			req:       StartReq{WallLevel: api.LevelNone},
			opts:      RunOptions{WallNone: true},
			wantLevel: "",
			wantImage: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m host.Manifest
			applyGuestWallMeta(&m, tc.req, tc.opts)
			gotLevel := ""
			if m.Wall != nil {
				gotLevel = m.Wall.Level
			}
			gotImage := ""
			if m.Image != nil {
				gotImage = m.Image.Ref
			}
			if gotLevel != tc.wantLevel || gotImage != tc.wantImage {
				t.Fatalf("got (level=%q, image=%q), want (%q, %q)", gotLevel, gotImage, tc.wantLevel, tc.wantImage)
			}
		})
	}
}

func TestMarshalHolderStartConfigPeerCheck(t *testing.T) {
	selfPID := os.Getpid()
	for _, tc := range []struct {
		name            string
		opts            RunOptions
		primarySession  string
		session         string
		reqRequireUnit  bool
		wantCheck       bool
		wantRequireUnit bool
		wantUnitID      string
		wantInitPID     int
	}{
		{
			name:            "wall-none primary enables host peer check and propagates require unit",
			opts:            RunOptions{WallNone: true},
			session:         "prim1111",
			reqRequireUnit:  true,
			wantCheck:       true,
			wantRequireUnit: true,
			wantUnitID:      "prim1111",
			wantInitPID:     selfPID,
		},
		{
			name:            "wall-none child inherits require unit from sandbox even when req omits it",
			opts:            RunOptions{WallNone: true},
			primarySession:  "prim1111",
			session:         "chld2222",
			reqRequireUnit:  false,
			wantCheck:       true,
			wantRequireUnit: true,
			wantUnitID:      "prim1111",
			wantInitPID:     selfPID,
		},
		{
			name:            "plain host-namespace runner enables host peer check",
			opts:            RunOptions{},
			session:         "pln11111",
			reqRequireUnit:  false,
			wantCheck:       true,
			wantRequireUnit: false,
			wantUnitID:      "pln11111",
			wantInitPID:     selfPID,
		},
		{
			name:            "isolated PIDNS wall omits host peer check",
			opts:            RunOptions{IsolatedPIDNS: true},
			session:         "proc1111",
			reqRequireUnit:  true,
			wantCheck:       false,
			wantRequireUnit: false,
		},
		{
			name:            "microvm wall omits host peer check",
			opts:            RunOptions{MicroVM: true},
			session:         "vm111111",
			reqRequireUnit:  true,
			wantCheck:       false,
			wantRequireUnit: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &runner{opts: tc.opts, primarySession: tc.primarySession, requireUnit: tc.primarySession != ""}
			raw, _, perr := r.marshalHolderStartConfig(context.Background(), StartReq{
				Session:     tc.session,
				Name:        "test",
				Agent:       "shell",
				Argv:        []string{"/bin/sh"},
				Cwd:         t.TempDir(),
				RequireUnit: tc.reqRequireUnit,
			}, []string{"PATH=/usr/bin:/bin"})
			if perr != nil {
				t.Fatalf("marshalHolderStartConfig: %+v", perr)
			}
			var cfg host.GuestStartConfig
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatalf("unmarshal GuestStartConfig: %v", err)
			}
			if cfg.HostPeerCheck != tc.wantCheck || cfg.RequireUnit != tc.wantRequireUnit || cfg.UnitSessionID != tc.wantUnitID || cfg.InitPID != tc.wantInitPID {
				t.Fatalf("got (HostPeerCheck=%v, RequireUnit=%v, UnitSessionID=%q, InitPID=%d), want (%v, %v, %q, %d)",
					cfg.HostPeerCheck, cfg.RequireUnit, cfg.UnitSessionID, cfg.InitPID, tc.wantCheck, tc.wantRequireUnit, tc.wantUnitID, tc.wantInitPID)
			}
		})
	}
}
