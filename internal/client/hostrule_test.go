package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestNormalizeRepoOriginCaseAndSchemes(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://GitHub.COM/Acme/Api.git", "github.com/Acme/Api"},
		{"git@GitHub.example.com:Acme/Api.git", "github.example.com/Acme/Api"},
		{"ssh://git@GitLab.example.com/Team/SubGroup/Repo.git/", "gitlab.example.com/Team/SubGroup/Repo"},
		{"https://user@GitHub.example.com/acme/repo@v2.git", "github.example.com/acme/repo@v2"},
		{"  http://Gitea.Local/Org/App  ", "gitea.local/Org/App"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := api.NormalizeRepoOrigin(tc.in); got != tc.want {
			t.Errorf("NormalizeRepoOrigin(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateAndMatchRepoPattern(t *testing.T) {
	badPatterns := []string{
		"",
		"   ",
		"*",
		"/*",
		"github.com/acme*",
		"github.com/*/api",
		"github.com/acme/*/*",
		"github.com/acme/*/sub/*",
	}
	for _, p := range badPatterns {
		if err := ValidateRepoPattern(p); err == nil {
			t.Errorf("ValidateRepoPattern(%q) = nil, want error", p)
		}
	}

	goodPatterns := []string{
		"github.com/acme/api",
		"github.com/acme/*",
		"github.com/acme/team/*",
	}
	for _, p := range goodPatterns {
		if err := ValidateRepoPattern(p); err != nil {
			t.Errorf("ValidateRepoPattern(%q) = %v, want nil", p, err)
		}
	}

	matchCases := []struct {
		pat  string
		repo string
		want bool
	}{
		{"github.com/acme/*", "github.com/acme/api", true},
		{"github.com/acme/*", "github.com/acme/team/api", true},
		{"github.com/acme/*", "github.com/acme", true},
		{"github.com/acme/*", "github.com/acme-labs/x", false},
		{"GitHub.COM/acme/*", "https://github.com/acme/api.git", true},
		{"github.com/Acme/*", "github.com/acme/api", false}, // path case preserved
		{"github.com/acme/infra", "github.com/acme/infra", true},
		{"github.com/acme/infra", "github.com/acme/infra-2", false},
	}
	for _, tc := range matchCases {
		if got := MatchRepoPattern(tc.pat, tc.repo); got != tc.want {
			t.Errorf("MatchRepoPattern(%q, %q) = %v, want %v", tc.pat, tc.repo, got, tc.want)
		}
	}

	repos := map[string]PolicyLayer{
		"github.com/acme/team/api": {},
		"github.com/acme/*":        {},
		"github.com/acme/team/*":   {},
		"github.com/other/*":       {},
	}
	got := MatchRepoSections("https://GitHub.COM/acme/team/api.git", repos)
	want := []string{"github.com/acme/*", "github.com/acme/team/*", "github.com/acme/team/api"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MatchRepoSections order = %v, want %v", got, want)
	}
}

func TestParseHostRule(t *testing.T) {
	if _, ok, err := ParseHostRule(nil); ok || err != nil {
		t.Fatalf("nil: ok=%v err=%v", ok, err)
	}
	if _, ok, err := ParseHostRule("   "); ok || err != nil {
		t.Fatalf("blank: ok=%v err=%v", ok, err)
	}
	r, ok, err := ParseHostRule("auto")
	if err != nil || !ok || !r.Auto || len(r.Hosts) != 0 {
		t.Fatalf("auto: r=%+v ok=%v err=%v", r, ok, err)
	}
	r, ok, err = ParseHostRule("mac1")
	if err != nil || !ok || r.Auto || !reflect.DeepEqual(r.Hosts, []string{"mac1"}) {
		t.Fatalf("mac1: r=%+v ok=%v err=%v", r, ok, err)
	}
	r, ok, err = ParseHostRule([]any{"mac1", "mac2", "mac1"})
	if err != nil || !ok || r.Auto || !reflect.DeepEqual(r.Hosts, []string{"mac1", "mac2"}) {
		t.Fatalf("list: r=%+v ok=%v err=%v", r, ok, err)
	}

	errCases := []struct {
		raw  any
		code string
	}{
		{42, "wrong_type"},
		{true, "wrong_type"},
		{[]any{123}, "wrong_type"},
		{[]any{}, "bad_value"},
		{[]string{"mac1", "auto"}, "bad_value"},
		{"-bad", "bad_value"},
		{"has space", "bad_value"},
	}
	for _, tc := range errCases {
		_, _, err := ParseHostRule(tc.raw)
		var hre *HostRuleError
		if !errors.As(err, &hre) || hre.Code != tc.code {
			t.Errorf("ParseHostRule(%#v) = %#v, want HostRuleError(%q)", tc.raw, err, tc.code)
		}
	}
}

func TestResolveHostRulePrecedenceAndListMerge(t *testing.T) {
	s := Settings{
		Repos: map[string]PolicyLayer{
			"github.com/acme/*": {
				Sandbox: PolicySandbox{
					Host:    []any{"mac1", "mac2"},
					Secrets: []string{"ACME_GITHUB_TOKEN"},
				},
			},
			"github.com/acme/infra": {
				Sandbox: PolicySandbox{
					Host: "mac2",
				},
			},
		},
		Profiles: map[string]PolicyLayer{
			"review": {
				Sandbox: PolicySandbox{
					Host: "nuc",
				},
			},
		},
	}

	// Org wildcard matches github.com/acme/api.
	m, ok, err := ResolveHostRule(s, "github.com/acme/api", "", nil)
	if err != nil || !ok || !reflect.DeepEqual(m.Rule.Hosts, []string{"mac1", "mac2"}) || m.FromPhrase() != "from the rule for github.com/acme/*" {
		t.Fatalf("org wildcard = (%+v, %v, %v)", m, ok, err)
	}

	// Exact repo wins over org wildcard for sandbox.host.
	m, ok, err = ResolveHostRule(s, "github.com/acme/infra", "", nil)
	if err != nil || !ok || !reflect.DeepEqual(m.Rule.Hosts, []string{"mac2"}) || m.FromPhrase() != "from the rule for github.com/acme/infra" {
		t.Fatalf("exact repo = (%+v, %v, %v)", m, ok, err)
	}

	// Profile wins over both repo sections.
	m, ok, err = ResolveHostRule(s, "github.com/acme/infra", "review", nil)
	if err != nil || !ok || !reflect.DeepEqual(m.Rule.Hosts, []string{"nuc"}) || m.FromPhrase() != "from profile review" {
		t.Fatalf("profile = (%+v, %v, %v)", m, ok, err)
	}

	// Session --set wins over profile and repo sections.
	m, ok, err = ResolveHostRule(s, "github.com/acme/infra", "review", "mac1")
	if err != nil || !ok || !reflect.DeepEqual(m.Rule.Hosts, []string{"mac1"}) || m.FromPhrase() != "from --set" {
		t.Fatalf("session --set = (%+v, %v, %v)", m, ok, err)
	}

	// Additive lists across wildcard + exact repo: infra still inherits ACME_GITHUB_TOKEN,
	// and --set sandbox.secrets=!ACME_GITHUB_TOKEN drops it.
	layers, _, matchedRepos, err := BuildConfigLayers(s, nil, "github.com/acme/infra", "", nil)
	if err != nil {
		t.Fatalf("BuildConfigLayers: %v", err)
	}
	if !reflect.DeepEqual(matchedRepos, []string{"github.com/acme/*", "github.com/acme/infra"}) {
		t.Fatalf("matchedRepos = %v", matchedRepos)
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge: %v", err)
	}
	if !reflect.DeepEqual(pol.Sandbox.Secrets, []string{"ACME_GITHUB_TOKEN"}) {
		t.Fatalf("merged secrets = %v, want [ACME_GITHUB_TOKEN]", pol.Sandbox.Secrets)
	}

	sessLayer := &api.Layer{Kind: api.LayerSession}
	if err := ApplySetOverride(sessLayer, "sandbox.secrets=!ACME_GITHUB_TOKEN"); err != nil {
		t.Fatalf("ApplySetOverride: %v", err)
	}
	layersDrop, _, _, err := BuildConfigLayers(s, nil, "github.com/acme/infra", "", sessLayer)
	if err != nil {
		t.Fatalf("BuildConfigLayers drop: %v", err)
	}
	polDrop, err := grant.Merge(layersDrop, grant.MergeOptions{Now: time.Now()})
	if err != nil {
		t.Fatalf("grant.Merge drop: %v", err)
	}
	if len(polDrop.Sandbox.Secrets) != 0 {
		t.Fatalf("merged secrets after drop = %v, want empty", polDrop.Sandbox.Secrets)
	}
}

func TestResolveHostWithRulesTable(t *testing.T) {
	mac1 := Host{Name: "mac1", SSH: "mac1", Trusted: true}
	mac2 := Host{Name: "mac2", SSH: "mac2", Trusted: true}
	nuc := Host{Name: "nuc", SSH: "nuc", Trusted: true}
	shared := Host{Name: "cloud", SSH: "cloud", Machine: &Machine{Provider: "e2b"}}
	hosts := []Host{mac1, mac2, nuc, shared}

	cases := []struct {
		name       string
		opts       ResolveHostOptions
		wantHost   string
		wantCands  []string
		wantAuto   bool
		wantSource string
		wantCode   string
	}{
		{
			name: "explicit host beats rule even if rule names unknown host",
			opts: ResolveHostOptions{
				Arg:         "nuc",
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"missing"}}, SourceKind: "repo", Label: "github.com/acme/*"},
				Hosts:       hosts,
				HostsLoaded: true,
				EnvSet:      true,
			},
			wantHost:   "nuc",
			wantSource: "arg",
		},
		{
			name: "dash beats rule",
			opts: ResolveHostOptions{
				Arg:         "-",
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"mac1"}}, SourceKind: "repo", Label: "github.com/acme/*"},
				Hosts:       hosts,
				HostsLoaded: true,
				EnvSet:      true,
				LastSet:     true,
				Last:        &LastSession{Host: "nuc"},
			},
			wantHost:   "nuc",
			wantSource: "last",
		},
		{
			name: "explicit auto beats rule",
			opts: ResolveHostOptions{
				Arg:         "auto",
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"mac1"}}, SourceKind: "repo", Label: "github.com/acme/*"},
				Hosts:       hosts,
				HostsLoaded: true,
				EnvSet:      true,
			},
			wantAuto:   true,
			wantSource: "auto",
		},
		{
			name: "rule with single host beats default",
			opts: ResolveHostOptions{
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"mac2"}}, SourceKind: "repo", Label: "github.com/acme/infra"},
				Hosts:       hosts,
				HostsLoaded: true,
				Default:     "nuc",
				EnvSet:      true,
			},
			wantHost:   "mac2",
			wantCands:  []string{"mac2"},
			wantSource: "rule",
		},
		{
			name: "rule with list preserves ordered candidates",
			opts: ResolveHostOptions{
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"mac1", "mac2"}}, SourceKind: "repo", Label: "github.com/acme/*"},
				Hosts:       hosts,
				HostsLoaded: true,
				Default:     "nuc",
				EnvSet:      true,
			},
			wantHost:   "mac1",
			wantCands:  []string{"mac1", "mac2"},
			wantSource: "rule",
		},
		{
			name: "rule with auto returns auto from rule",
			opts: ResolveHostOptions{
				Rule:        &MatchedHostRule{Rule: HostRule{Auto: true}, SourceKind: "profile", Label: "profile burst"},
				Hosts:       hosts,
				HostsLoaded: true,
				Default:     "nuc",
				EnvSet:      true,
			},
			wantAuto:   true,
			wantSource: "rule",
		},
		{
			name: "rule may name a shared host",
			opts: ResolveHostOptions{
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"cloud"}}, SourceKind: "profile", Label: "profile cloud"},
				Hosts:       hosts,
				HostsLoaded: true,
				EnvSet:      true,
			},
			wantHost:   "cloud",
			wantCands:  []string{"cloud"},
			wantSource: "rule",
		},
		{
			name: "rule naming unsaved host fails with host_unknown",
			opts: ResolveHostOptions{
				Rule:        &MatchedHostRule{Rule: HostRule{Hosts: []string{"mac1", "mac3"}}, SourceKind: "repo", Label: "github.com/acme/*"},
				Hosts:       hosts,
				HostsLoaded: true,
				Default:     "nuc",
				EnvSet:      true,
			},
			wantCode: "host_unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveHost(tc.opts)
			if tc.wantCode != "" {
				var ue *UserError
				if !errors.As(err, &ue) || ue.Code != tc.wantCode {
					t.Fatalf("err = %#v, want UserError(%q)", err, tc.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Auto != tc.wantAuto || got.Source != tc.wantSource || got.Host.Name != tc.wantHost {
				t.Fatalf("got = %+v, want host=%q auto=%v source=%q", got, tc.wantHost, tc.wantAuto, tc.wantSource)
			}
			if tc.wantCands != nil {
				var names []string
				for _, c := range got.Candidates {
					names = append(names, c.Name)
				}
				if !reflect.DeepEqual(names, tc.wantCands) {
					t.Fatalf("candidates = %v, want %v", names, tc.wantCands)
				}
			}
		})
	}
}

func TestLabelsNeverAffectPlacementOrGrants(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	plainHosts := []Host{
		{Name: "alpha", SSH: "alpha", Trusted: true},
		{Name: "beta", SSH: "beta", Trusted: true},
	}
	labelledHosts := []Host{
		{Name: "alpha", SSH: "alpha", Trusted: true, Labels: map[string]string{"location": "annex", "env": "prod", "gpu": "yes"}},
		{Name: "beta", SSH: "beta", Trusted: true, Labels: map[string]string{"location": "homelab", "team": "core"}},
	}

	r1, err := ResolveHost(ResolveHostOptions{Hosts: plainHosts, HostsLoaded: true, Default: "beta", EnvSet: true})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ResolveHost(ResolveHostOptions{Hosts: labelledHosts, HostsLoaded: true, Default: "beta", EnvSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if r1.Host.Name != r2.Host.Name || r1.Source != r2.Source {
		t.Fatalf("ResolveHost differed with labels: %+v vs %+v", r1, r2)
	}

	facts := map[string]FactsResult{
		"alpha": {Host: plainHosts[0], Awake: true, RTT: 5 * time.Millisecond, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 8 << 30, DiskFree: 40 << 30}},
		"beta":  {Host: plainHosts[1], Awake: true, RTT: 20 * time.Millisecond, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 << 30, DiskFree: 40 << 30}},
	}
	need := api.Need{Memory: 2 << 30, MinLevel: api.LevelMicroVM}
	req := PlaceRequest{Settings: DefaultSettings(), Need: need, Now: now}

	ok1, rej1 := Filter(BuildCandidates(plainHosts, facts), need, req, nil)
	ok2, rej2 := Filter(BuildCandidates(labelledHosts, facts), need, req, nil)
	rank1 := Rank(ok1, req.Settings, need, nil, now)
	rank2 := Rank(ok2, req.Settings, need, nil, now)
	if len(rej1) != len(rej2) || len(rank1) != len(rank2) || rank1[0].Host.Name != rank2[0].Host.Name {
		t.Fatalf("Filter/Rank differed with labels: (%d,%v) vs (%d,%v)", len(rej1), rank1, len(rej2), rank2)
	}

	s := Settings{
		Secrets: map[string]any{
			"ACME_GITHUB_TOKEN": map[string]any{"run": "echo tok", "on_hosts": []any{"alpha"}},
		},
	}
	if err1, err2 := CheckSecretGrant(s, plainHosts[0], []string{"ACME_GITHUB_TOKEN"}), CheckSecretGrant(s, labelledHosts[0], []string{"ACME_GITHUB_TOKEN"}); (err1 != nil) != (err2 != nil) {
		t.Fatalf("CheckSecretGrant(alpha) differed: %v vs %v", err1, err2)
	}
	err1 := CheckSecretGrant(s, plainHosts[1], []string{"ACME_GITHUB_TOKEN"})
	err2 := CheckSecretGrant(s, labelledHosts[1], []string{"ACME_GITHUB_TOKEN"})
	if err1 == nil || err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("CheckSecretGrant(beta) differed: %v vs %v", err1, err2)
	}
}

func TestSecretNotHereMessageAndHint(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"ACME_GITHUB_TOKEN": map[string]any{
				"run":      "echo tok",
				"on_hosts": []any{"mac1", "mac2"},
			},
		},
	}
	err := CheckSecretGrant(s, Host{Name: "nuc", Trusted: true}, []string{"ACME_GITHUB_TOKEN"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != KindRefused {
		t.Fatalf("err = %#v, want secret_not_here (KindRefused)", err)
	}
	if ue.Msg != "ACME_GITHUB_TOKEN may go only to mac1 and mac2" {
		t.Errorf("msg = %q", ue.Msg)
	}
	if !strings.Contains(ue.Hint, "new mac1") || !strings.Contains(ue.Hint, "--set sandbox.secrets=!ACME_GITHUB_TOKEN") {
		t.Errorf("hint = %q", ue.Hint)
	}
}

func TestHostPassOverAndNoHostError(t *testing.T) {
	if r, ok := HostPassOverReason(&UserError{Code: api.CodeNoRoom}); !ok || r != "has no room" {
		t.Fatalf("no_room = (%q, %v)", r, ok)
	}
	if r, ok := HostPassOverReason(&UserError{Code: api.CodeDraining}); !ok || r != "is draining" {
		t.Fatalf("draining = (%q, %v)", r, ok)
	}
	for _, code := range []string{api.CodeLevelBelow, "wall_unavailable", "wall_setup"} {
		if r, ok := HostPassOverReason(&UserError{Code: code}); !ok || r != "cannot run this wall level" {
			t.Fatalf("%s = (%q, %v), want cannot run this wall level", code, r, ok)
		}
	}
	if HasHostRuleValue(nil) || HasHostRuleValue([]string(nil)) || HasHostRuleValue([]any(nil)) {
		t.Fatal("HasHostRuleValue must be false for nil values and typed nil slices")
	}
	if !HasHostRuleValue("") || !HasHostRuleValue([]string{}) || !HasHostRuleValue([]any{}) {
		t.Fatal("HasHostRuleValue must be true for explicit empty string and empty slices")
	}
	if _, ok := HostPassOverReason(&UserError{Code: "secret_not_here", Kind: KindRefused}); ok {
		t.Fatal("secret_not_here must not pass over")
	}
	if _, ok := HostPassOverReason(context.Canceled); ok {
		t.Fatal("context.Canceled must not pass over")
	}
	for _, nonPassOver := range []error{
		&UserError{Code: "seed_failed", Msg: "git bundle failed"},
		&UserError{Code: "git_op", Msg: "git failed"},
		&UserError{Code: "no_git", Msg: "git not installed"},
		&UserError{Code: "agent_missing", Msg: "claude not installed"},
		os.ErrPermission,
		errors.New("unexpected local error"),
	} {
		if r, ok := HostPassOverReason(nonPassOver); ok {
			t.Errorf("HostPassOverReason(%v) = (%q, true), want passOver=false", nonPassOver, r)
		}
	}
	for _, connErr := range []error{
		ErrUnreachable,
		ErrClosed,
		context.DeadlineExceeded,
		&UserError{Code: "unreachable", Msg: "away"},
		&UserError{Code: "timeout", Msg: "timed out"},
	} {
		if r, ok := HostPassOverReason(connErr); !ok || r != "is away" {
			t.Errorf("HostPassOverReason(%v) = (%q, %v), want (is away, true)", connErr, r, ok)
		}
	}

	passed := []HostPassOver{{Host: "mac1", Reason: "has no room"}}
	if got := FormatPassOverNotice(passed, "mac2"); got != "mac1 has no room, so mac2." {
		t.Errorf("FormatPassOverNotice = %q", got)
	}
	ue := NoHostError("github.com/acme/*", []HostPassOver{
		{Host: "mac1", Reason: "is away"},
		{Host: "mac2", Reason: "has no room"},
	}, []Host{{Name: "mac1"}, {Name: "mac2"}, {Name: "nuc"}})
	if ue.Code != "no_host" || ue.Msg != "no host in the rule for github.com/acme/* can take this session: mac1 is away and mac2 has no room" {
		t.Fatalf("NoHostError = %+v", ue)
	}
	if !strings.Contains(ue.Hint, "new nuc") {
		t.Errorf("NoHostError hint = %q, want nuc suggestion", ue.Hint)
	}
}

func TestResolveLaptopRepoOriginSeedBeatsCwd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	mkRepo := func(origin string) string {
		dir := t.TempDir()
		runGit := func(args ...string) {
			gctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(gctx, "git", append([]string{"-C", dir}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		runGit("init", "-q")
		runGit("remote", "add", "origin", origin)
		return dir
	}
	acmeDir := mkRepo("git@github.com:acme/api.git")
	webDir := mkRepo("https://GitHub.COM/other/web.git")

	if got := ResolveLaptopRepoOrigin(context.Background(), nil, acmeDir); got != "github.com/acme/api" {
		t.Fatalf("cwd origin = %q, want github.com/acme/api", got)
	}
	if got := ResolveLaptopRepoOrigin(context.Background(), []string{webDir}, acmeDir); got != "github.com/other/web" {
		t.Fatalf("--seed origin = %q, want github.com/other/web", got)
	}
}
