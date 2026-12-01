package brand

import (
	"strings"
	"testing"
)

func TestEnvPrefixDerivedFromName(t *testing.T) {
	want := strings.ToUpper(Name) + "_"
	if got := EnvPrefix(); got != want {
		t.Fatalf("EnvPrefix() = %q, want %q", got, want)
	}
	if got := Env("DEBUG_FILE"); got != want+"DEBUG_FILE" {
		t.Fatalf("Env(DEBUG_FILE) = %q, want %q", got, want+"DEBUG_FILE")
	}
}
