package host

import (
	"testing"
)

// TestCheckNewSessionArgsValidatesSandboxEnv verifies Agy #15.
func TestCheckNewSessionArgsValidatesSandboxEnv(t *testing.T) {
	if err := checkNewSessionArgs(NewArgs{
		SandboxEnv: map[string]string{"BAD=KEY": "1"},
	}); err == nil {
		t.Fatal("checkNewSessionArgs accepted invalid SandboxEnv key with '='")
	}
	if err := checkNewSessionArgs(NewArgs{
		SandboxEnv: map[string]string{"GOOD_KEY": "has\x00nul"},
	}); err == nil {
		t.Fatal("checkNewSessionArgs accepted SandboxEnv value with NUL byte")
	}
	if err := checkNewSessionArgs(NewArgs{
		SandboxEnv: map[string]string{"GOOD_KEY": "ok"},
	}); err != nil {
		t.Fatalf("checkNewSessionArgs rejected valid SandboxEnv: %v", err)
	}
}
