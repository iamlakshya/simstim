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
	c := Check{ID: "restore-after-restart", Name: "restore after restart"}
	if !SystemdUser() {
		c.Detail = "no systemd user manager; sessions are not restored after a restart"
		return c
	}
	dir := unitDir()
	unit := restoreUnitText()
	path := filepath.Join(dir, restoreUnit())
	before := "absent"
	if exists(path) {
		before = "present"
	}
	_ = RecordFootprint(FootprintEntry{Kind: FootprintUnit, Target: restoreUnit(), Path: path, Before: before})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		c.Detail = err.Error()
		return c
	}
	if old, err := os.ReadFile(path); err != nil || string(old) != unit {
		if err := writeFileAtomicSync(path, []byte(unit), 0o644, true, false); err != nil {
			c.Detail = err.Error()
			return c
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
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
	ectx, ecancel := context.WithTimeout(context.Background(), 10*time.Second)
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
