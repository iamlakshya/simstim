package guest

import (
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
