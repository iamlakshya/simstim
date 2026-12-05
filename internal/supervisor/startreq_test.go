package supervisor

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
)

func TestBuildStartReqPropagatesWallAndImage(t *testing.T) {
	t.Run("walled microvm carries wall level and image ref", func(t *testing.T) {
		s := &Supervisor{
			id: "abcd2345",
			m: &host.Manifest{
				ID:   "abcd2345",
				Name: "app",
				Wall: &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
				Image: &host.ManifestImage{
					Ref:            "docker.io/library/buildpack-deps:trixie-scm",
					PlatformDigest: "sha256:1111",
				},
			},
		}
		req, err := s.buildStartReq(nil, nil)
		if err != nil {
			t.Fatalf("buildStartReq: %v", err)
		}
		if req.WallLevel != api.LevelMicroVM {
			t.Errorf("WallLevel = %q, want %q", req.WallLevel, api.LevelMicroVM)
		}
		if req.ImageRef != "docker.io/library/buildpack-deps:trixie-scm" {
			t.Errorf("ImageRef = %q, want buildpack-deps ref", req.ImageRef)
		}
	})

	t.Run("unwalled session leaves image ref empty", func(t *testing.T) {
		s := &Supervisor{
			id: "efgh6789",
			m: &host.Manifest{
				ID:   "efgh6789",
				Name: "unwalled",
				Wall: &host.WallRecord{Level: api.LevelNone, Driver: api.LevelNone},
			},
		}
		req, err := s.buildStartReq(nil, nil)
		if err != nil {
			t.Fatalf("buildStartReq: %v", err)
		}
		if req.WallLevel != api.LevelNone || req.ImageRef != "" {
			t.Errorf("unwalled req = (level=%q, image=%q), want (none, empty)", req.WallLevel, req.ImageRef)
		}
		if req.RequireUnit {
			t.Errorf("RequireUnit = true when s.peerCheck=false, want false")
		}
	})

	t.Run("peerCheck propagates RequireUnit", func(t *testing.T) {
		s := &Supervisor{
			id:        "efgh6789",
			peerCheck: true,
			m: &host.Manifest{
				ID:   "efgh6789",
				Name: "unwalled",
				Wall: &host.WallRecord{Level: api.LevelNone, Driver: api.LevelNone},
			},
		}
		req, err := s.buildStartReq(nil, nil)
		if err != nil {
			t.Fatalf("buildStartReq: %v", err)
		}
		if !req.RequireUnit {
			t.Errorf("RequireUnit = false when s.peerCheck=true, want true")
		}
	})
}
