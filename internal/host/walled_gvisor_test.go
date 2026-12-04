package host

import (
	"context"
	"errors"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestGVisorWalledProbeErrorCodes(t *testing.T) {
	orig := probeGVisorWall
	t.Cleanup(func() { probeGVisorWall = orig })

	cases := []struct {
		name     string
		probe    wall.Probe
		wantCode string
	}{
		{
			name: "structured runtime_missing maps without prose matching",
			probe: wall.Probe{
				Code:   "runtime_missing",
				Reason: "custom prose without keywords",
				Fix:    brand.HostBinary + " wall install gvisor",
			},
			wantCode: "runtime_missing",
		},
		{
			name: "structured wall_setup maps without prose matching",
			probe: wall.Probe{
				Code:   "wall_setup",
				Reason: "custom setup failure text",
				Fix:    "sudo apparmor_parser -r /etc/apparmor.d/" + brand.Name + "-runsc",
			},
			wantCode: "wall_setup",
		},
		{
			name: "empty probe code defaults to wall_unavailable",
			probe: wall.Probe{
				Reason: "runsc smoke test failed: exit status 1",
				Fix:    "check host doctor",
			},
			wantCode: "wall_unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probeGVisorWall = func(context.Context) wall.Probe {
				return tc.probe
			}
			_, err := newGVisorWalled(context.Background(), NewArgs{Wall: "gvisor"})
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != tc.wantCode || pe.Hint == "" {
				t.Fatalf("err = %#v, want proto.Error{Code:%q, Hint:...}", err, tc.wantCode)
			}
		})
	}
}
