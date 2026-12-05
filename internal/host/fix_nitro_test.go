package host

import (
	"context"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall"
)

func stubNitroFixProbe(t *testing.T, goos string, p wall.Probe) {
	t.Helper()
	origOS := nitroFixGOOS
	origFn := nitroProbeFn
	t.Cleanup(func() {
		nitroFixGOOS = origOS
		nitroProbeFn = origFn
	})
	nitroFixGOOS = goos
	nitroProbeFn = func(context.Context) wall.Probe { return p }
}

func TestNitroFixManualRootSteps(t *testing.T) {
	t.Run("non-linux returns none", func(t *testing.T) {
		stubNitroFixProbe(t, "darwin", wall.Probe{
			OK:    false,
			Fix:   `sudo setfacl -m "u:ec2-user:rw" /dev/nitro_enclaves`,
			Facts: map[string]string{"nitro_present": "true", "nitro_usable": "false"},
		})
		if fixes := nitroFix(); len(fixes) != 0 {
			t.Fatalf("darwin nitroFix = %+v, want none", fixes)
		}
	})

	t.Run("ready or absent nitro returns none", func(t *testing.T) {
		stubNitroFixProbe(t, "linux", wall.Probe{OK: true, Facts: map[string]string{"nitro_present": "true", "nitro_usable": "true"}})
		if fixes := nitroFix(); len(fixes) != 0 {
			t.Fatalf("ready nitroFix = %+v, want none", fixes)
		}
		stubNitroFixProbe(t, "linux", wall.Probe{OK: false, Fix: "launch EC2", Facts: map[string]string{"nitro_present": "false"}})
		if fixes := nitroFix(); len(fixes) != 0 {
			t.Fatalf("absent nitroFix = %+v, want none", fixes)
		}
	})

	t.Run("setfacl manual fix", func(t *testing.T) {
		cmd := `sudo setfacl -m "u:ec2-user:rw" /dev/nitro_enclaves`
		stubNitroFixProbe(t, "linux", wall.Probe{
			OK:     false,
			Reason: "/dev/nitro_enclaves is not open to ec2-user (permission denied)",
			Fix:    cmd,
			Facts:  map[string]string{"nitro_present": "true", "nitro_usable": "false"},
		})
		fixes := nitroFix()
		if len(fixes) != 1 || fixes[0].ID != nitroFixID || !fixes[0].Manual || fixes[0].Command != cmd || !strings.Contains(fixes[0].Action, "setfacl") {
			t.Fatalf("nitroFix setfacl = %+v", fixes)
		}
	})

	t.Run("missing acl package manual fix", func(t *testing.T) {
		cmd := "install the acl package (sudo dnf install -y acl) so setfacl can grant access to /dev/nitro_enclaves"
		stubNitroFixProbe(t, "linux", wall.Probe{
			OK:     false,
			Reason: "/dev/nitro_enclaves is not open to ec2-user (permission denied)",
			Fix:    cmd,
			Facts:  map[string]string{"nitro_present": "true", "nitro_usable": "false"},
		})
		fixes := nitroFix()
		if len(fixes) != 1 || !fixes[0].Manual || fixes[0].Command != cmd || !strings.Contains(fixes[0].Action, "acl package") {
			t.Fatalf("nitroFix missing acl = %+v", fixes)
		}
	})
}

func TestNitroManualFixNeverAutoRuns(t *testing.T) {
	secretHome(t)
	stubNitroFixProbe(t, "linux", wall.Probe{
		OK:     false,
		Reason: "/dev/nitro_enclaves is not open to ec2-user (permission denied)",
		Fix:    `sudo setfacl -m "u:ec2-user:rw" /dev/nitro_enclaves`,
		Facts:  map[string]string{"nitro_present": "true", "nitro_usable": "false"},
	})
	res := Fixes(api.FixArgs{Apply: true, IDs: []string{nitroFixID}})
	f, ok := fixByID(res, nitroFixID)
	if !ok || !f.Manual || f.Done || f.Error != "" {
		t.Fatalf("manual nitro fix after Apply=true: %+v (found=%v)", f, ok)
	}
}
