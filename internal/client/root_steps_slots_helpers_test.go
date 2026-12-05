package client_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func makeFakeSlotAccountShims(t *testing.T, stateDir string) string {
	t.Helper()
	binDir := filepath.Join(t.TempDir(), "shims")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "users"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "groups"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "groups", "kvm"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	writeShim := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	qState := client.SingleQuotePOSIX(stateDir)
	writeShim("id", `if [ "${1:-}" = "-u" ] && [ -n "${2:-}" ]; then
  [ -f `+qState+`/users/"$2" ] || exit 1
  echo 999
  exit 0
fi
exec /usr/bin/id "$@"`)
	writeShim("getent", `if [ "${1:-}" = "group" ] && [ -n "${2:-}" ]; then
  [ -f `+qState+`/groups/"$2" ] || exit 2
  echo "$2:x:999:"
  exit 0
fi
exec /usr/bin/getent "$@"`)
	writeShim("useradd", `for a in "$@"; do acct="$a"; done
printf '%s\n' "$*" > `+qState+`/users/"$acct"
printf '' > `+qState+`/groups/"$acct"
printf 'useradd %s\n' "$*" >> `+qState+`/ops.log`)
	writeShim("usermod", `printf 'usermod %s\n' "$*" >> `+qState+`/ops.log`)
	writeShim("userdel", `rm -f `+qState+`/users/"$1"
printf 'userdel %s\n' "$1" >> `+qState+`/ops.log`)
	writeShim("groupdel", `rm -f `+qState+`/groups/"$1"
printf 'groupdel %s\n' "$1" >> `+qState+`/ops.log`)
	writeShim("setfacl", `printf 'setfacl %s\n' "$*" >> `+qState+`/ops.log`)
	writeShim("udevadm", `printf 'udevadm %s\n' "$*" >> `+qState+`/ops.log`)
	return binDir
}

func rewriteSlotsScriptForRoot(root, sc string) string {
	sc = rewriteLauncherScriptForRoot(root, sc)
	sc = strings.ReplaceAll(sc, "/dev/nitro_enclaves", filepath.Join(root, "dev", "nitro_enclaves"))
	sc = strings.ReplaceAll(sc, "/etc/udev/rules.d", filepath.Join(root, "etc", "udev", "rules.d"))
	return sc
}
