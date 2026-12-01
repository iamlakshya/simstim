package guest

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestConfigureGuestEtcFailsOnPasswdOrGroupReadError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("write-only file permission test requires non-root Unix")
	}

	t.Run("unreadable passwd returns error without overwriting", func(t *testing.T) {
		root := t.TempDir()
		etcDir := filepath.Join(root, "etc")
		if err := os.MkdirAll(etcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		orig := "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
		passwdPath := filepath.Join(etcDir, "passwd")
		if err := os.WriteFile(passwdPath, []byte(orig), 0o200); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(passwdPath, 0o600) })

		if _, err := configureGuestEtc(root, vmBootConfig{}); err == nil {
			t.Fatal("configureGuestEtc succeeded when /etc/passwd was unreadable, want read error")
		}
		if err := os.Chmod(passwdPath, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(passwdPath)
		if err != nil || string(got) != orig {
			t.Fatalf("/etc/passwd was overwritten despite read failure: %q (%v)", string(got), err)
		}
	})

	t.Run("unreadable group returns error without overwriting", func(t *testing.T) {
		root := t.TempDir()
		etcDir := filepath.Join(root, "etc")
		if err := os.MkdirAll(etcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		orig := "root:x:0:\ndocker:x:998:alice\n"
		groupPath := filepath.Join(etcDir, "group")
		if err := os.WriteFile(groupPath, []byte(orig), 0o200); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(groupPath, 0o600) })

		if _, err := configureGuestEtc(root, vmBootConfig{Docker: true}); err == nil {
			t.Fatal("configureGuestEtc succeeded when /etc/group was unreadable, want read error")
		}
		if err := os.Chmod(groupPath, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(groupPath)
		if err != nil || string(got) != orig {
			t.Fatalf("/etc/group was overwritten despite read failure: %q (%v)", string(got), err)
		}
	})

	t.Run("missing passwd and group still initialise cleanly", func(t *testing.T) {
		root := t.TempDir()
		if _, err := configureGuestEtc(root, vmBootConfig{}); err != nil {
			t.Fatalf("configureGuestEtc with missing /etc files: %v", err)
		}
		passwd, err := os.ReadFile(filepath.Join(root, "etc", "passwd"))
		if err != nil || !strings.Contains(string(passwd), "agent:x:") {
			t.Fatalf("passwd = %q (%v), want agent entry", string(passwd), err)
		}
		group, err := os.ReadFile(filepath.Join(root, "etc", "group"))
		if err != nil || !strings.Contains(string(group), "agent:x:") {
			t.Fatalf("group = %q (%v), want agent entry", string(group), err)
		}
	})
}
