package apparmor

import (
	"context"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCommandsAndProvisionScript(t *testing.T) {
	fallback := FallbackCmd()
	if strings.Count(fallback, "sudo") != 1 {
		t.Errorf("FallbackCmd must be one sudo command: %q", fallback)
	}
	if fallback != InstallCmd(false, false) {
		t.Errorf("FallbackCmd = %q, want InstallCmd(false, false)", fallback)
	}
	if strings.Contains(fallback, "bubblewrap") {
		t.Errorf("FallbackCmd should not reinstall bubblewrap: %q", fallback)
	}
	withBwrap := InstallCmd(true, false)
	if !strings.Contains(withBwrap, "bubblewrap apparmor-profiles apparmor-utils") {
		t.Errorf("InstallCmd(true, false) = %q", withBwrap)
	}
	extraOnly := InstallCmd(false, true)
	if strings.Contains(extraOnly, "apt-get") {
		t.Errorf("InstallCmd(false, true) should not invoke apt-get: %q", extraOnly)
	}

	script := UbuntuProvisionScript()
	for _, want := range []string{
		"#!/bin/sh",
		"bubblewrap apparmor-profiles apparmor-utils",
		BwrapRestrict,
		BwrapPlain,
		BwrapExtra,
		"apparmor_parser -r",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("UbuntuProvisionScript missing %q:\n%s", want, script)
		}
	}
	if runtime.GOOS != "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n rejected UbuntuProvisionScript: %v\n%s", err, out)
		}
	}

	if got := RunscProfilePath("demo-runsc"); got != "/etc/apparmor.d/demo-runsc" {
		t.Errorf("RunscProfilePath = %q, want /etc/apparmor.d/demo-runsc", got)
	}
	if got := RunscAttachPath("/home/user.linux/.local/share/demo/runsc"); got != "/home/user.linux/.local/share/demo/runsc" {
		t.Errorf("RunscAttachPath(plain) = %q", got)
	}
	if got := RunscAttachPath("/home/user dir/\"runsc\"\n"); got != `"/home/user dir/\"runsc\""` {
		t.Errorf("RunscAttachPath(quoted) = %q", got)
	}
	prof := RunscProfile("demo-runsc", "/home/u/.local/share/demo/runsc")
	for _, want := range []string{"abi <abi/4.0>,", "profile demo-runsc /home/u/.local/share/demo/runsc flags=(unconfined)", "userns,"} {
		if !strings.Contains(prof, want) {
			t.Errorf("RunscProfile missing %q:\n%s", want, prof)
		}
	}
}

func TestLeafPackageImportsOnlyStdlib(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("unquote %s in %s: %v", spec.Path.Value, name, err)
			}
			if strings.Contains(path, ".") {
				t.Errorf("%s imports non-stdlib package %q; apparmor must remain a pure stdlib leaf package", name, path)
			}
		}
	}
}
