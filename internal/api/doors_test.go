package api

import (
	"strings"
	"testing"
	"unicode"
)

func TestNormalizePushRepoLowercasesHostPathAndGitSuffix(t *testing.T) {
	for _, tc := range []struct {
		raw       string
		wantHost  string
		wantPath  string
		wantCanon string
	}{
		{"github.com/Acme/Repo", "github.com", "acme/repo", "github.com/acme/repo"},
		{"https://GitHub.COM/Acme/Repo.GIT", "github.com", "acme/repo", "github.com/acme/repo"},
		{"git@github.com:Acme/Repo.Git", "github.com", "acme/repo", "github.com/acme/repo"},
		{"ssh://GitLab.example.com./Org/SubGroup/App.git/", "gitlab.example.com", "org/subgroup/app", "gitlab.example.com/org/subgroup/app"},
	} {
		host, repoPath, canon, err := NormalizePushRepo(tc.raw)
		if err != nil {
			t.Errorf("NormalizePushRepo(%q) unexpected err: %v", tc.raw, err)
			continue
		}
		if host != tc.wantHost || repoPath != tc.wantPath || canon != tc.wantCanon {
			t.Errorf("NormalizePushRepo(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, host, repoPath, canon, tc.wantHost, tc.wantPath, tc.wantCanon)
		}
	}

	for _, bad := range []string{
		"",
		"   ",
		"github.com/acme/*",
		"github.com/acme",
		"github.com/acme/../other",
		"ftp://github.com/acme/repo",
		"github.com/acme/repo?x=1",
	} {
		if _, _, _, err := NormalizePushRepo(bad); err == nil {
			t.Errorf("NormalizePushRepo(%q) succeeded, want error", bad)
		}
	}
}

func TestValidDoorMatchesIsValidDoor(t *testing.T) {
	doors := ValidDoors()
	if len(doors) != 8 {
		t.Fatalf("len(ValidDoors()) = %d, want 8", len(doors))
	}
	for _, d := range doors {
		if !IsValidDoor(d) || !ValidDoor(Door(d)) {
			t.Errorf("door %q: IsValidDoor=%v ValidDoor=%v, want both true", d, IsValidDoor(d), ValidDoor(Door(d)))
		}
	}
	for _, bad := range []string{"", "NET", "unknown", "shell"} {
		if IsValidDoor(bad) || ValidDoor(Door(bad)) {
			t.Errorf("invalid door %q: IsValidDoor=%v ValidDoor=%v, want both false", bad, IsValidDoor(bad), ValidDoor(Door(bad)))
		}
	}
}

func TestImperativeTryHintsAreCapitalisedAndPunctuated(t *testing.T) {
	checkHint := func(name, hint string) {
		t.Helper()
		if hint == "" {
			t.Errorf("%s: empty hint", name)
			return
		}
		runes := []rune(hint)
		if !unicode.IsUpper(runes[0]) {
			t.Errorf("%s: hint %q does not start with an uppercase letter", name, hint)
		}
		if !strings.HasSuffix(hint, ".") {
			t.Errorf("%s: hint %q does not end with a full stop", name, hint)
		}
	}

	for name, hint := range map[string]string{
		"NetworkUnknownHint": NetworkUnknownHint,
		"NetworkHoldHint":    NetworkHoldHint,
		"NetworkAskOpenHint": NetworkAskOpenHint,
		"SandboxPresetHint":  SandboxPresetHint,
		"PullMaxHint":        PullMaxHint,
		"CPMaxHint":          CPMaxHint,
		"SandboxSystemHint":  SandboxSystemHint,
		"PackageLevelHint":   PackageLevelHint,
		"ReleaseAgeHint":     ReleaseAgeHint,
		"NoKVMVirtHint":      NoKVMVirtHint,
	} {
		checkHint(name, hint)
	}

	errs := map[string]error{}
	_, errs["ParsePullMode"] = ParsePullMode("bogus")
	_, errs["NormalizeModelToolHost"] = NormalizeModelToolHost("")
	_, _, _, errs["NormalizePushRepo/empty"] = NormalizePushRepo("")
	_, _, _, errs["NormalizePushRepo/wildcard"] = NormalizePushRepo("github.com/acme/*")
	_, errs["NormalizeSecretHost/empty"] = NormalizeSecretHost("")
	_, errs["NormalizeSecretHost/scheme"] = NormalizeSecretHost("https://api.anthropic.com")
	_, errs["NormalizeGatewayRoute/invalid"] = NormalizeGatewayRoute("a/b")
	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: expected error", name)
			continue
		}
		_, hint, ok := strings.Cut(err.Error(), "Try: ")
		if !ok {
			t.Errorf("%s: error %q missing Try: hint", name, err.Error())
			continue
		}
		checkHint(name, hint)
	}
}
