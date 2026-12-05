package gvisor

import (
	"slices"
	"strings"
	"testing"
)

func TestRunArgsInvariants(t *testing.T) {
	args := RunArgs("/tmp/s/runsc", "/tmp/s/bundle", "s-abc123", 3)
	if err := ValidateRunArgs(args); err != nil {
		t.Fatalf("ValidateRunArgs(%v): %v", args, err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--root /tmp/s/runsc",
		"--network=none",
		"--directfs=false",
		"--ignore-cgroups",
		"--host-uds=none",
		"run --bundle /tmp/s/bundle --pass-fd 3:3 s-abc123",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("RunArgs missing %q in %q", want, joined)
		}
	}
	if strings.Contains(joined, "rootless") {
		t.Errorf("RunArgs must never contain --rootless: %q", joined)
	}

	// Smoke-test args without --pass-fd still satisfy all invariants.
	smoke := RunArgs("/tmp/s/runsc", "/tmp/s/bundle", "smoke-1", -1)
	if err := ValidateRunArgs(smoke); err != nil {
		t.Fatalf("ValidateRunArgs(smoke): %v", err)
	}
	if slices.Contains(smoke, "--pass-fd") {
		t.Errorf("smoke args unexpectedly contain --pass-fd: %v", smoke)
	}
}

func TestValidateRunArgsRefusesForbiddenFlags(t *testing.T) {
	badCases := [][]string{
		{"--root", "/r", "--rootless", "--network=none", "--directfs=false", "--ignore-cgroups", "--host-uds=none", "run", "id"},
		{"--root", "/r", "--network=host", "--directfs=false", "--ignore-cgroups", "--host-uds=none", "run", "id"},
		{"--root", "/r", "--network=sandbox", "--directfs=false", "--ignore-cgroups", "--host-uds=none", "run", "id"},
		{"--root", "/r", "--network=none", "--directfs=true", "--ignore-cgroups", "--host-uds=none", "run", "id"},
		{"--root", "/r", "--network=none", "--directfs=false", "--ignore-cgroups", "--host-uds=open", "run", "id"},
		{"--root", "/r", "--network=none", "--directfs=false", "--ignore-cgroups", "--host-uds=all", "run", "id"},
		{"--root", "/r", "--network=none", "--directfs=false", "--host-uds=none", "run", "id"},
	}
	for _, args := range badCases {
		if err := ValidateRunArgs(args); err == nil {
			t.Errorf("ValidateRunArgs(%v) = nil, want error", args)
		}
	}
}
