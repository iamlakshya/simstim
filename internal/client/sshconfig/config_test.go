package sshconfig

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestHostKeyAndConfigLifecycle(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	if IsConfigured(home) {
		t.Fatal("IsConfigured = true before setup")
	}
	key1, err := EnsureHostKey(state)
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}
	key2, err := EnsureHostKey(state)
	if err != nil {
		t.Fatalf("second EnsureHostKey: %v", err)
	}
	if !bytes.Equal(key1.PublicKey().Marshal(), key2.PublicKey().Marshal()) {
		t.Error("host key was regenerated instead of reused")
	}
	cfgPath, khPath, err := WriteFiles(home, key1, "")
	if err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	if IsConfigured(home) {
		t.Fatal("IsConfigured = true before Include line was added")
	}
	cfgBytes, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(cfgBytes), "ProxyCommand "+brand.Name+" ssh-proxy %n") {
		t.Errorf("config = %s", cfgBytes)
	}
	khBytes, _ := os.ReadFile(khPath)
	if !strings.HasPrefix(string(khBytes), "*."+brand.Name+" ssh-ed25519 ") {
		t.Errorf("known_hosts = %s", khBytes)
	}

	// Pre-populate ~/.ssh/config and ensure Include goes at the top, idempotently.
	_, _, _, userCfg := ConfigPaths(home)
	if err := os.WriteFile(userCfg, []byte("Host other\n  User bob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := EnsureInclude(home)
	if err != nil || !changed {
		t.Fatalf("EnsureInclude = %v, %v", changed, err)
	}
	if !IsConfigured(home) {
		t.Fatal("IsConfigured = false after WriteFiles + EnsureInclude")
	}
	changed2, err := EnsureInclude(home)
	if err != nil || changed2 {
		t.Fatalf("second EnsureInclude = %v, %v", changed2, err)
	}
	gotUser, _ := os.ReadFile(userCfg)
	if !strings.HasPrefix(string(gotUser), IncludeLine()+"\n") || !strings.Contains(string(gotUser), "Host other") {
		t.Errorf("user config = %q", gotUser)
	}

	// Remove cleans up both.
	remInc, remDir, err := Remove(home)
	if err != nil || !remInc || !remDir {
		t.Fatalf("Remove = (%v, %v, %v)", remInc, remDir, err)
	}
	if IsConfigured(home) {
		t.Fatal("IsConfigured = true after Remove")
	}
	gotAfter, _ := os.ReadFile(userCfg)
	if strings.Contains(string(gotAfter), IncludeLine()) || !strings.Contains(string(gotAfter), "Host other") {
		t.Errorf("after Remove = %q", gotAfter)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("config file still exists: %v", err)
	}
}

func TestCheckOpenSSHDetectsVulnerableSSH(t *testing.T) {
	dir := t.TempDir()
	// Fake ssh that exits 0 (accepts probe$x) => must be refused.
	badSSH := filepath.Join(dir, "bad-ssh")
	if err := os.WriteFile(badSSH, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenSSH(context.Background(), badSSH); !errors.Is(err, ErrOldOpenSSH) {
		t.Errorf("bad ssh = %v, want ErrOldOpenSSH", err)
	}
	// Fake ssh that rejects probe$x with non-zero => must pass.
	goodSSH := filepath.Join(dir, "good-ssh")
	if err := os.WriteFile(goodSSH, []byte("#!/bin/sh\nexit 255\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenSSH(context.Background(), goodSSH); err != nil {
		t.Errorf("good ssh = %v, want nil", err)
	}
	// Missing ssh binary must fail rather than passing the probe.
	if err := CheckOpenSSH(context.Background(), filepath.Join(dir, "missing-ssh")); err == nil || errors.Is(err, ErrOldOpenSSH) {
		t.Errorf("missing ssh = %v, want launch error", err)
	}
	// Cancelled context must fail rather than passing the probe.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CheckOpenSSH(cctx, goodSSH); err == nil || errors.Is(err, ErrOldOpenSSH) {
		t.Errorf("cancelled check = %v, want context error", err)
	}
	// Timeout AFTER child starts must fail with DeadlineExceeded, not pass as ExitError.
	slowSSH := filepath.Join(dir, "slow-ssh")
	if err := os.WriteFile(slowSSH, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tctx, tcancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer tcancel()
	if err := CheckOpenSSH(tctx, slowSSH); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timed-out running ssh = %v, want context.DeadlineExceeded", err)
	}
	// Non-255 crash (for example missing shared library -> exit 127) must fail.
	crashSSH := filepath.Join(dir, "crash-ssh")
	if err := os.WriteFile(crashSSH, []byte("#!/bin/sh\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenSSH(context.Background(), crashSSH); err == nil || errors.Is(err, ErrOldOpenSSH) {
		t.Errorf("crashing ssh = %v, want error", err)
	}
	// Signal kill must fail rather than passing.
	sigSSH := filepath.Join(dir, "sig-ssh")
	if err := os.WriteFile(sigSSH, []byte("#!/bin/sh\nkill -9 $$\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenSSH(context.Background(), sigSSH); err == nil || errors.Is(err, ErrOldOpenSSH) {
		t.Errorf("signal-killed ssh = %v, want error", err)
	}
}

func TestScopedIncludePromotedToGlobalScope(t *testing.T) {
	home := t.TempDir()
	key, err := EnsureHostKey(filepath.Join(home, "state"))
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}
	if _, _, err := WriteFiles(home, key, ""); err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	_, _, _, userCfg := ConfigPaths(home)
	scoped := "Host work\n  User alice\n  " + IncludeLine() + "\n"
	if err := os.WriteFile(userCfg, []byte(scoped), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsConfigured(home) {
		t.Fatal("IsConfigured = true for Include scoped inside Host block, want false")
	}
	changed, err := EnsureInclude(home)
	if err != nil || !changed {
		t.Fatalf("EnsureInclude(scoped) = (%v, %v), want (true, nil)", changed, err)
	}
	if !IsConfigured(home) {
		t.Fatal("IsConfigured = false after EnsureInclude promoted Include to global scope")
	}
	got, err := os.ReadFile(userCfg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if !strings.HasPrefix(text, IncludeLine()+"\n") {
		t.Errorf("user config does not start with global Include:\n%s", text)
	}
	if strings.Count(text, IncludeLine()) != 1 {
		t.Errorf("expected single Include line after promotion, got:\n%s", text)
	}
	if !strings.Contains(text, "Host work\n  User alice") {
		t.Errorf("existing Host block was lost:\n%s", text)
	}
	if changed2, err := EnsureInclude(home); err != nil || changed2 {
		t.Fatalf("second EnsureInclude = (%v, %v), want (false, nil)", changed2, err)
	}
}

func TestWriteFilesProxyCmdQuotingPercentAndControlRejection(t *testing.T) {
	home := t.TempDir()
	key, err := EnsureHostKey(filepath.Join(home, "state"))
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}
	_, _, err = WriteFiles(home, key, brand.Name+"\nProxyCommand evil")
	if !errors.Is(err, ErrInvalidProxyCmd) {
		t.Fatalf("WriteFiles newline err = %v, want ErrInvalidProxyCmd", err)
	}
	if strings.Contains(err.Error(), "Try:") {
		t.Errorf("WriteFiles plain error embeds Try: hint: %q", err.Error())
	}
	if _, _, err := WriteFiles(home, key, brand.Name+"\x00bad"); !errors.Is(err, ErrInvalidProxyCmd) {
		t.Fatalf("WriteFiles NUL err = %v, want ErrInvalidProxyCmd", err)
	}

	cases := []struct {
		name     string
		proxyCmd string
		wantLine string
	}{
		{
			name:     "raw path with spaces",
			proxyCmd: "/My Apps/" + brand.Name,
			wantLine: "ProxyCommand '/My Apps/" + brand.Name + "' ssh-proxy %n",
		},
		{
			name:     "percent in unquoted path",
			proxyCmd: "/tmp/100%/" + brand.Name,
			wantLine: "ProxyCommand '/tmp/100%%/" + brand.Name + "' ssh-proxy %n",
		},
		{
			name:     "percent token in path",
			proxyCmd: "/tmp/%h/" + brand.Name,
			wantLine: "ProxyCommand '/tmp/%%h/" + brand.Name + "' ssh-proxy %n",
		},
		{
			name:     "spaces and percent in path",
			proxyCmd: "/My 100% Apps/" + brand.Name,
			wantLine: "ProxyCommand '/My 100%% Apps/" + brand.Name + "' ssh-proxy %n",
		},
		{
			name:     "literal single quotes in raw path",
			proxyCmd: "'/My Apps/" + brand.Name + "'",
			wantLine: "ProxyCommand ''\\''/My Apps/" + brand.Name + "'\\''' ssh-proxy %n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, _, err := WriteFiles(home, key, tc.proxyCmd)
			if err != nil {
				t.Fatalf("WriteFiles(%q): %v", tc.proxyCmd, err)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(got), tc.wantLine) {
				t.Errorf("config missing %q:\n%s", tc.wantLine, got)
			}
		})
	}
}

func TestConfigReadBoundsRejectOversizedUserConfig(t *testing.T) {
	home := t.TempDir()
	key, err := EnsureHostKey(filepath.Join(home, "state"))
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}
	if _, _, err := WriteFiles(home, key, ""); err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	_, _, _, userCfg := ConfigPaths(home)
	oversized := append([]byte(IncludeLine()+"\n"), bytes.Repeat([]byte("#"), int(maxSSHConfigBytes)+1)...)
	if err := os.WriteFile(userCfg, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if IsConfigured(home) {
		t.Fatal("IsConfigured = true on oversized ~/.ssh/config, want false")
	}
	if _, err := EnsureInclude(home); err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("EnsureInclude on oversized config = %v, want size limit error", err)
	}
	if _, _, err := Remove(home); err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("Remove on oversized config = %v, want size limit error", err)
	}
}

func TestRemovePropagatesStatError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0000 permission check requires non-root Unix")
	}
	home := t.TempDir()
	dir, _, _, _ := ConfigPaths(home)
	sshDir := filepath.Dir(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sshDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sshDir, 0o700) })
	if _, _, err := Remove(home); err == nil {
		t.Fatal("Remove succeeded despite unreadable ~/.ssh directory, want error")
	}
}
