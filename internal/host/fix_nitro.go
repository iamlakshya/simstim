package host

import (
	"context"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

const nitroFixID = "nitro-access"

// Test hooks for the Nitro manual root-step fix.
var (
	nitroFixGOOS = runtime.GOOS
	nitroProbeFn = func(ctx context.Context) wall.Probe { return nitro.Driver{}.Probe(ctx) }
)

// nitroFix returns a manual one-time root-step fix for host doctor --fix when
// /dev/nitro_enclaves is present on a Linux EC2 host but not accessible to the
// user (isolation spec 14.4.2, P6.4). Nothing here runs sudo.
func nitroFix() []fixItem {
	return nitroFixContext(context.Background())
}

func nitroFixContext(ctx context.Context) []fixItem {
	if nitroFixGOOS != "linux" {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p := nitroProbeFn(pctx)
	if p.OK || p.Facts["nitro_present"] != "true" || p.Facts["nitro_usable"] != "false" || p.Fix == "" {
		return nil
	}
	return []fixItem{{Fix: api.Fix{
		ID:      nitroFixID,
		Problem: p.Reason,
		Action:  nitroFixAction(p),
		Command: p.Fix,
		Manual:  true,
	}}}
}

func nitroFixAction(p wall.Probe) string {
	if strings.HasPrefix(p.Fix, "sudo setfacl ") {
		return "grant /dev/nitro_enclaves access with setfacl (one-time root step; add a udev rule via host add to persist across reboots)"
	}
	return "install the acl package so setfacl can grant access to /dev/nitro_enclaves (one-time step)"
}
