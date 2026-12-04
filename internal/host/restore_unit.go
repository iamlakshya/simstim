package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// restoreUnit is the systemd user unit that runs restore at boot.
func restoreUnit() string { return brand.Name + "-restore.service" }

// restoreUnitText is the restore unit's file.
func restoreUnitText() string {
	return fmt.Sprintf(`[Unit]
Description=Restore %s sessions after a restart
After=default.target

[Service]
Type=oneshot
ExecStart=%s restore

[Install]
WantedBy=default.target
`, brand.DisplayName, currentHelper())
}

// InstallRestoreUnit writes and enables the boot-time restore unit.
func InstallRestoreUnit() Check {
	return InstallRestoreUnitContext(context.Background())
}

// InstallRestoreUnitContext is InstallRestoreUnit bounded by ctx.
func InstallRestoreUnitContext(ctx context.Context) Check {
	c := Check{ID: "restore-after-restart", Name: "restore after restart"}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		c.Detail = err.Error()
		return c
	}
	if !SystemdUser() { //nolint:contextcheck // SystemdUser uses bounded internal probes
		c.Detail = "no systemd user manager; sessions are not restored after a restart"
		return c
	}
	dir := unitDir()
	if dir == "" || !filepath.IsAbs(dir) {
		c.Detail = "cannot find systemd user unit folder without HOME or XDG_CONFIG_HOME"
		return c
	}
	unit := restoreUnitText()
	path := filepath.Join(dir, restoreUnit())
	before := "absent"
	if exists(path) {
		before = "present"
	}
	_ = RecordFootprintContext(ctx, FootprintEntry{Kind: FootprintUnit, Target: restoreUnit(), Path: path, Before: before})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		c.Detail = err.Error()
		return c
	}
	if old, err := os.ReadFile(path); err != nil || string(old) != unit {
		if err := writeFileAtomicSync(path, []byte(unit), 0o644, true, false); err != nil {
			c.Detail = err.Error()
			return c
		}
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
		out, derr := systemctl(rctx, "daemon-reload")
		rcancel()
		if derr != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = derr.Error()
			}
			c.Detail = "could not reload systemd user units: " + msg
			return c
		}
	}
	ectx, ecancel := context.WithTimeout(ctx, 10*time.Second)
	out, err := systemctl(ectx, "enable", restoreUnit())
	ecancel()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		c.Detail = "could not enable it: " + msg
		return c
	}
	c.OK, c.Detail = true, "sessions come back after a host restart"
	return c
}
