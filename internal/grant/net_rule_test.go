package grant

import (
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestMatchesAnyNetLockSymmetricHostsAndHTTPScopes(t *testing.T) {
	mustRule := func(raw string, isDeny bool) NetRule {
		t.Helper()
		r, err := ParseNetRule(raw, isDeny)
		if err != nil {
			t.Fatalf("ParseNetRule(%q, %v): %v", raw, isDeny, err)
		}
		return r
	}

	cases := []struct {
		name      string
		lockRaw   string
		allowRaw  string
		wantMatch bool
	}{
		{
			name:      "exact lock blocks broader wildcard allow",
			lockRaw:   "evil.example.com",
			allowRaw:  "*.example.com",
			wantMatch: true,
		},
		{
			name:      "apex lock does not match subdomain-only wildcard allow",
			lockRaw:   "example.com",
			allowRaw:  "*.example.com",
			wantMatch: false,
		},
		{
			name:      "narrower wildcard lock blocks broader wildcard allow",
			lockRaw:   "*.sub.example.com",
			allowRaw:  "*.example.com",
			wantMatch: true,
		},
		{
			name:      "broader wildcard lock blocks narrower wildcard allow",
			lockRaw:   "*.example.com",
			allowRaw:  "*.sub.example.com",
			wantMatch: true,
		},
		{
			name:      "HTTP-scoped lock blocks unscoped host allow",
			lockRaw:   "GET api.example.com/admin",
			allowRaw:  "api.example.com",
			wantMatch: true,
		},
		{
			name:      "HTTP-scoped lock blocks unscoped wildcard allow",
			lockRaw:   "GET api.example.com/admin",
			allowRaw:  "*.example.com",
			wantMatch: true,
		},
		{
			name:      "method-only lock blocks path-only allow on same host",
			lockRaw:   "POST api.example.com/admin",
			allowRaw:  "api.example.com/admin",
			wantMatch: true,
		},
		{
			name:      "narrower path lock blocks broader path wildcard allow",
			lockRaw:   "GET api.example.com/v1/admin",
			allowRaw:  "GET api.example.com/v1/*",
			wantMatch: true,
		},
		{
			name:      "crossed wildcard paths overlap",
			lockRaw:   "GET api.example.com/v1/*/secret",
			allowRaw:  "GET api.example.com/v1/org/*",
			wantMatch: true,
		},
		{
			name:      "disjoint HTTP methods do not overlap",
			lockRaw:   "POST api.example.com/admin",
			allowRaw:  "GET api.example.com/admin",
			wantMatch: false,
		},
		{
			name:      "disjoint literal paths do not overlap",
			lockRaw:   "GET api.example.com/admin",
			allowRaw:  "GET api.example.com/public",
			wantMatch: false,
		},
		{
			name:      "disjoint ports do not overlap",
			lockRaw:   "evil.example.com:8443",
			allowRaw:  "*.example.com:443",
			wantMatch: false,
		},
		{
			name:      "wildcard trailing-slash lock blocks narrower subpath allow",
			lockRaw:   "GET api.github.com/repos/*/settings/",
			allowRaw:  "GET api.github.com/repos/acme/settings/branches",
			wantMatch: true,
		},
		{
			name:      "wildcard trailing-slash lock blocks matching directory allow",
			lockRaw:   "GET api.github.com/repos/*/settings/",
			allowRaw:  "GET api.github.com/repos/acme/settings/",
			wantMatch: true,
		},
		{
			name:      "wildcard trailing-slash lock does not overlap parent without slash",
			lockRaw:   "GET api.github.com/repos/*/settings/",
			allowRaw:  "GET api.github.com/repos/acme/settings",
			wantMatch: false,
		},
		{
			name:      "exact path lock without trailing slash does not overlap trailing slash prefix",
			lockRaw:   "GET api.example.com/v1/items",
			allowRaw:  "GET api.example.com/v1/items/",
			wantMatch: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lr := mustRule(tc.lockRaw, true)
			ar := mustRule(tc.allowRaw, false)
			got, _ := MatchesAnyNetLock([]NetRule{lr}, ar)
			if got != tc.wantMatch {
				t.Fatalf("MatchesAnyNetLock(%q, %q) = %v, want %v", tc.lockRaw, tc.allowRaw, got, tc.wantMatch)
			}
		})
	}

	// End-to-end Merge must return PolicyLockedError when a session allow
	// is a superset of a locked exact host or HTTP-scoped lock.
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		lock  string
		allow string
	}{
		{"evil.example.com", "*.example.com"},
		{"*.sub.example.com", "*.example.com"},
		{"GET api.example.com/admin", "api.example.com"},
	} {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Deny: []string{tc.lock}}},
			{Kind: api.LayerSession, Network: &api.LayerNetwork{Allow: []string{tc.allow}}},
		}, MergeOptions{Now: now})
		if _, ok := IsPolicyLocked(err); !ok {
			t.Errorf("Merge(lock=%q, allow=%q) err = %v, want *PolicyLockedError", tc.lock, tc.allow, err)
		}
	}
}

func TestMatchPathPatternBoundedTimeAndSemantics(t *testing.T) {
	// Semantics parity checks.
	checks := []struct {
		pat  string
		path string
		want bool
	}{
		{"", "/anything", true},
		{"/**", "/a/b/c", true},
		{"/v1/", "/v1/", true},
		{"/v1/", "/v1/items/1", true},
		{"/v1/", "/v1", false},
		{"/v1/**", "/v1", true},
		{"/v1/**", "/v1/", true},
		{"/v1/**", "/v1/a/b", true},
		{"/v1/**", "/v2/a", false},
		{"/repos/*/issues", "/repos/foo/issues", true},
		{"/repos/*/issues", "/repos/foo/bar/issues", false},
		{"/a/**/b/**/c", "/a/b/c", true},
		{"/a/**/b/**/c", "/a/x/y/b/z/c", true},
		{"/a/**/b/**/c", "/a/x/y/b/z/d", false},
		{"/pre-*-suf", "/pre-mid-suf", true},
		{"/a*a", "/a", false},
		// Exact and wildcard patterns without trailing slash must not match a trailing slash.
		{"/v1/items", "/v1/items", true},
		{"/v1/items", "/v1/items/", false},
		{"/repos/*/issues", "/repos/foo/issues/", false},
		{"/v1/*", "/v1/", false},
		{"/v1/*", "/v1/items/", false},
		{"/a/**/b", "/a/b/", false},
		// Wildcard patterns with trailing slash keep prefix semantics.
		{"/repos/*/issues/", "/repos/acme/issues/", true},
		{"/repos/*/issues/", "/repos/acme/issues/123", true},
		{"/repos/*/issues/", "/repos/acme/issues/123/comments", true},
		{"/repos/*/issues/", "/repos/acme/issues", false},
		{"/a/**/b/", "/a/x/b/c", true},
		{"/a/**/b/", "/a/x/b/", true},
		{"/a/**/b/", "/a/x/b", false},
	}
	for _, tc := range checks {
		if got := MatchPathPattern(tc.pat, tc.path); got != tc.want {
			t.Errorf("MatchPathPattern(%q, %q) = %v, want %v", tc.pat, tc.path, got, tc.want)
		}
	}

	// Regression test for exponential backtracking on repeated "**" globs.
	// Before the DP fix, 6 "**" segments against 35 "/a" + "/c" took ~80ms
	// and 3 "**" segments against 300 "/a" + "/c" took ~200ms; with O(P*S) DP
	// even 8 "**" globs against 300 segments complete in microseconds.
	for _, tc := range []struct {
		pat  string
		path string
	}{
		{"/**/a/**/a/**/a/**/a/**/a/**/a/b", strings.Repeat("/a", 35) + "/c"},
		{"/**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/a/b", strings.Repeat("/a", 300) + "/c"},
	} {
		start := time.Now()
		if MatchPathPattern(tc.pat, tc.path) {
			t.Fatalf("MatchPathPattern(%q, len=%d) = true, want false", tc.pat, len(tc.path))
		}
		if elapsed := time.Since(start); elapsed > 10*time.Millisecond {
			t.Fatalf("MatchPathPattern backtracking took %v (> 10ms) for %q", elapsed, tc.pat)
		}
	}

	// ValidatePathPattern rejects oversized patterns and excessive segment counts.
	if err := ValidatePathPattern("/" + strings.Repeat("a", maxPathPatternBytes)); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Errorf("oversized path pattern err = %v, want error with Try:", err)
	}
	if err := ValidatePathPattern(strings.Repeat("/a", maxPathPatternSegments+1)); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Errorf("excessive path segments err = %v, want error with Try:", err)
	}
}
