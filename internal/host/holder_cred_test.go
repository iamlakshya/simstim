package host

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHost2PlaceGuestAgentInCgroupChecksErrors(t *testing.T) {
	if err := placeGuestAgentInCgroup(12345, nil); err != nil {
		t.Fatalf("nil guestConfig returned error: %v", err)
	}
	if err := placeGuestAgentInCgroup(12345, &guestConfig{}); err != nil {
		t.Fatalf("empty agentCgroup returned error: %v", err)
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux cgroup placement test")
	}
	missing := filepath.Join(t.TempDir(), "missing-cgroup")
	if err := placeGuestAgentInCgroup(12345, &guestConfig{agentCgroup: missing}); err == nil {
		t.Fatal("placeGuestAgentInCgroup succeeded for missing cgroup directory, want error")
	}
	okDir := t.TempDir()
	procsPath := filepath.Join(okDir, "cgroup.procs")
	if err := os.WriteFile(procsPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := placeGuestAgentInCgroup(4242, &guestConfig{agentCgroup: okDir}); err != nil {
		t.Fatalf("placeGuestAgentInCgroup valid dir: %v", err)
	}
	got, err := os.ReadFile(procsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "4242" {
		t.Fatalf("cgroup.procs = %q, want %q", string(got), "4242")
	}
}
