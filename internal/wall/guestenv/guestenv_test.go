package guestenv

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func etcByName(files []EtcFile) map[string]EtcFile {
	out := make(map[string]EtcFile, len(files))
	for _, f := range files {
		out[f.Name] = f
	}
	return out
}

func TestSyntheticEtcFilesUsesConstantsAndSanitisesGuestHome(t *testing.T) {
	uid := strconv.Itoa(GuestUID)
	gid := strconv.Itoa(GuestGID)

	files := etcByName(SyntheticEtcFiles("/home/dev", false, nil))
	wantPasswd := "agent:x:" + uid + ":" + gid + ":agent:/home/dev:/bin/sh\n"
	if !strings.Contains(string(files["passwd"].Data), wantPasswd) {
		t.Fatalf("passwd = %q, want %q", files["passwd"].Data, wantPasswd)
	}
	wantGroup := "agent:x:" + gid + ":\n"
	if !strings.Contains(string(files["group"].Data), wantGroup) {
		t.Fatalf("group = %q, want %q", files["group"].Data, wantGroup)
	}
	if !strings.Contains(string(files["resolv.conf"].Data), "Direct DNS is disabled") {
		t.Fatalf("resolv.conf with shareNet=false = %q", files["resolv.conf"].Data)
	}

	// Whitespace-only or colon/newline-bearing guestHome falls back to GuestHome.
	for _, bad := range []string{"", "   ", "\n", "/home/dev:x", "/home/dev\nroot::0:0:::"} {
		got := etcByName(SyntheticEtcFiles(bad, false, nil))["passwd"].Data
		wantDefault := "agent:x:" + uid + ":" + gid + ":agent:" + GuestHome + ":/bin/sh\n"
		if !strings.Contains(string(got), wantDefault) {
			t.Errorf("SyntheticEtcFiles(%q) passwd = %q, want default home %q", bad, got, GuestHome)
		}
	}
}

func TestSyntheticEtcFilesInjectsAndCapsResolvConf(t *testing.T) {
	var seenPath string
	files := etcByName(SyntheticEtcFiles(GuestHome, true, func(p string) ([]byte, error) {
		seenPath = p
		return []byte("nameserver 192.0.2.53\n"), nil
	}))
	if seenPath != "/etc/resolv.conf" {
		t.Fatalf("readFile path = %q, want /etc/resolv.conf", seenPath)
	}
	if got := string(files["resolv.conf"].Data); got != "nameserver 192.0.2.53\n" {
		t.Fatalf("resolv.conf = %q, want injected nameserver", got)
	}

	// Read error falls back to disabled DNS.
	errFiles := etcByName(SyntheticEtcFiles(GuestHome, true, func(string) ([]byte, error) {
		return nil, errors.New("boom")
	}))
	if !strings.Contains(string(errFiles["resolv.conf"].Data), "Direct DNS is disabled") {
		t.Fatalf("resolv.conf on error = %q, want fallback", errFiles["resolv.conf"].Data)
	}

	// Oversized resolv.conf is rejected in favour of fallback.
	bigFiles := etcByName(SyntheticEtcFiles(GuestHome, true, func(string) ([]byte, error) {
		return bytes.Repeat([]byte("a"), MaxResolvConfBytes+1), nil
	}))
	if !strings.Contains(string(bigFiles["resolv.conf"].Data), "Direct DNS is disabled") {
		t.Fatalf("resolv.conf over cap was not rejected")
	}
}

func TestReadFileBounded(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.conf")
	if err := os.WriteFile(small, []byte("nameserver 1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFileBounded(small, 64)
	if err != nil || string(got) != "nameserver 1.1.1.1\n" {
		t.Fatalf("ReadFileBounded(small) = (%q, %v)", got, err)
	}

	big := filepath.Join(dir, "big.conf")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileBounded(big, 64); err == nil {
		t.Fatal("ReadFileBounded(big) = nil, want size limit error")
	}

	if _, err := ReadFileBounded(dir, 64); err == nil {
		t.Fatal("ReadFileBounded(dir) = nil, want non-regular error")
	}
}
