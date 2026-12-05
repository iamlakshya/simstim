package client

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestEffectivePlaceNeedReturnsInvalidSettingsMemoryMax(t *testing.T) {
	s := DefaultSettings()
	s.Sessions.MemoryMax = "not-a-size"

	_, _, _, err := EffectivePlaceNeed(s, "claude", 0, false, 0, false)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "bad_config" {
		t.Fatalf("EffectivePlaceNeed(invalid memory_max) err = %#v, want UserError{Code:bad_config}", err)
	}
}

func TestWithMemoryMaxContextUsesContextualStorePathInHint(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err := os.WriteFile(st.SettingsPath(), []byte("[sessions]\nmemory_max = \"not-a-size\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := WithStore(t.Context(), st)

	_, err := withMemoryMaxContext(ctx, NewArgs{})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "bad_config" {
		t.Fatalf("withMemoryMaxContext err = %#v, want UserError{Code:bad_config}", err)
	}
	if !strings.Contains(ue.Hint, st.SettingsPath()) {
		t.Fatalf("hint = %q, want contextual config path %q", ue.Hint, st.SettingsPath())
	}
}
