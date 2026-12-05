package client

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestValidateMirrorCopyDirEnforcesDepthVisitedAndSkippedCaps(t *testing.T) {
	home := setHome(t)

	// 1. Nesting past defaultWalkMaxDepth fails with cp_too_big even under maxEntries.
	deep := filepath.Join(home, "deep")
	cur := deep
	for i := range defaultWalkMaxDepth + 2 {
		cur = filepath.Join(cur, fmt.Sprintf("d%02d", i))
	}
	if err := os.MkdirAll(cur, 0o700); err != nil {
		t.Fatal(err)
	}
	var ue *UserError
	if _, _, _, err := validateMirrorCopyDir(deep, 1<<20, 500, api.MirrorPrivateSkip); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("deep validateMirrorCopyDir err = %#v, want cp_too_big", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. Skipped entries (symlinks) still count toward the visited entry budget.
	manyLinks := filepath.Join(home, "links")
	if err := os.MkdirAll(manyLinks, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := os.Symlink("missing", filepath.Join(manyLinks, fmt.Sprintf("link-%02d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := validateMirrorCopyDir(manyLinks, 1<<20, 10, api.MirrorPrivateSkip); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("symlink-heavy validateMirrorCopyDir err = %#v, want cp_too_big", err)
	}

	// 3. Skipped slice is bounded at defaultMaxSkippedEntries plus omission marker.
	cappedLinks := filepath.Join(home, "capped-links")
	if err := os.MkdirAll(cappedLinks, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range defaultMaxSkippedEntries + 40 {
		if err := os.Symlink("missing", filepath.Join(cappedLinks, fmt.Sprintf("link-%03d", i))); err != nil {
			t.Fatal(err)
		}
	}
	_, skipped, _, err := validateMirrorCopyDir(cappedLinks, 1<<20, defaultMaxSkippedEntries+100, api.MirrorPrivateSkip)
	if err != nil {
		t.Fatalf("validateMirrorCopyDir capped links: %v", err)
	}
	if len(skipped) != defaultMaxSkippedEntries+1 || skipped[len(skipped)-1] != "... (additional skipped entries omitted)" {
		t.Fatalf("skipped len=%d last=%q, want %d with omission marker", len(skipped), skipped[len(skipped)-1], defaultMaxSkippedEntries+1)
	}
}

func TestCollectAgentSettingsEnforcesDepthAndVisitedCaps(t *testing.T) {
	// 1. Deeply nested agent settings directories exceed defaultWalkMaxDepth.
	homeDeep := setHome(t)
	cur := filepath.Join(homeDeep, ".claude", "commands")
	for i := range defaultWalkMaxDepth + 2 {
		cur = filepath.Join(cur, fmt.Sprintf("d%02d", i))
	}
	if err := os.MkdirAll(cur, 0o700); err != nil {
		t.Fatal(err)
	}
	var ue *UserError
	if _, _, err := CollectAgentSettings(homeDeep, "claude"); !errors.As(err, &ue) || ue.Code != "mirror_settings_too_big" {
		t.Fatalf("deep CollectAgentSettings err = %#v, want mirror_settings_too_big", err)
	}

	// 2. Excess empty directories/rejected entries hit the visited-entry cap.
	homeWide := setHome(t)
	cmdDir := filepath.Join(homeWide, ".claude", "commands")
	if err := os.MkdirAll(cmdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range api.MaxMirrorHomeFiles*4 + 10 {
		if err := os.Mkdir(filepath.Join(cmdDir, fmt.Sprintf("empty-%04d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := CollectAgentSettings(homeWide, "claude"); !errors.As(err, &ue) || ue.Code != "mirror_settings_too_big" {
		t.Fatalf("wide CollectAgentSettings err = %#v, want mirror_settings_too_big", err)
	}
}
