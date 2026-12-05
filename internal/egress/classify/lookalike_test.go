package classify

import "testing"

func TestShortBuiltinLookalikesAndRealNeighbours(t *testing.T) {
	t.Parallel()

	rs, err := DefaultRules()
	if err != nil {
		t.Fatalf("DefaultRules: %v", err)
	}
	userAllowed := []string{"myci.org", "demo.org"}

	// Visually close substitutions (i/j/l/1, o/0, rn/m, vv/w, cl/d) and adjacent
	// swaps on 4- and 5-letter built-in protected hosts must be refused.
	for _, bad := range []string{
		"pypj.org",
		"pypl.org",
		"pyp1.org",
		"pyip.org",
		"ppyi.org",
		"files.pypj.org",
		"npmis.org",
		"npmls.org",
		"npm1s.org",
		"npmsj.org",
		"nmpjs.org",
		"nprnjs.org",
		"registry.npmsj.org",
	} {
		info, err := NormaliseHost(bad)
		if err != nil {
			t.Fatalf("NormaliseHost(%q): %v", bad, err)
		}
		got, denied := rs.Check(info, "GET", "/", userAllowed)
		if !denied || got.Step != "lookalike" {
			t.Errorf("%q: Check = (%+v, %v), want fixed lookalike deny", bad, got, denied)
		}
	}

	// Real neighbours, insertions/deletions on 4-5 letter labels, non-visual
	// substitutions, and 4-5 letter user allow rules must stay allowed.
	for _, okHost := range []string{
		"pypi.org",
		"npmjs.org",
		"pypy.org",
		"pypa.io",
		"pypa.org",
		"npm.im",
		"npmjs.com",
		"pnpm.io",
		"pyp.org",
		"pypii.org",
		"npmj.org",
		"npmjss.org",
		"pypx.org",
		"npmks.org",
		// 4-letter user allow rules (not built-in) do not get the short-label check.
		"mycj.org",
		"myic.org",
		"dmeo.org",
		"clemo.org",
	} {
		info, err := NormaliseHost(okHost)
		if err != nil {
			t.Fatalf("NormaliseHost(%q): %v", okHost, err)
		}
		if got, denied := rs.Check(info, "GET", "/", userAllowed); denied {
			t.Errorf("unexpected fixed deny for %q: %+v", okHost, got)
		}
	}

	// Direct coverage of all visual-close classes (i/j/l/1, o/0, rn/m, vv/w, cl/d)
	// and adjacent swaps in shortBuiltinLookalike.
	for _, pair := range [][2]string{
		{"pypj", "pypi"},
		{"pypl", "pypi"},
		{"pyp1", "pypi"},
		{"pyip", "pypi"},
		{"f00b", "fo0b"},
		{"fo0b", "foob"},
		{"nprnjs", "npmjs"},
		{"npmjs", "nprnjs"},
		{"vveb", "web"},
		{"web", "vveb"},
		{"clocs", "docs"},
		{"docs", "clocs"},
	} {
		if !shortBuiltinLookalike(pair[0], pair[1]) {
			t.Errorf("shortBuiltinLookalike(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{
		{"pypy", "pypi"},
		{"pypa", "pypi"},
		{"pyp", "pypi"},
		{"pypii", "pypi"},
		{"npmj", "npmjs"},
		{"npmjss", "npmjs"},
		{"npmjz", "npmjs"},
	} {
		if shortBuiltinLookalike(pair[0], pair[1]) {
			t.Errorf("shortBuiltinLookalike(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}
