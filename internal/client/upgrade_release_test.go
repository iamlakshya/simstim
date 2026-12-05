package client

import "testing"

func TestNormalizeReleaseTagAndCompareSemver(t *testing.T) {
	for _, tc := range []struct {
		in      string
		wantTag string
		wantVer string
	}{
		{"v0.2.0", "v0.2.0", "0.2.0"},
		{"0.2.0", "v0.2.0", "0.2.0"},
		{"v1.10.3-rc.1", "v1.10.3-rc.1", "1.10.3-rc.1"},
		{"1.0.0+build.5", "v1.0.0+build.5", "1.0.0+build.5"},
	} {
		tag, ver, err := NormalizeReleaseTag(tc.in)
		if err != nil || tag != tc.wantTag || ver != tc.wantVer {
			t.Errorf("NormalizeReleaseTag(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.in, tag, ver, err, tc.wantTag, tc.wantVer)
		}
	}
	for _, bad := range []string{
		"", "dev", "v0.2", "v01.2.3", "../v0.2.0", "v0.2.0/foo", "-v0.2.0", "v0.2.0?x=1", "v0.2.0-",
		"v0.2.0+", "v0.2.0+%2e%2e%2fevil", "v0.2.0+\x1b[31m", "v0.2.0+a..b", "v0.2.0+foo/bar",
	} {
		if _, _, err := NormalizeReleaseTag(bad); err == nil {
			t.Errorf("NormalizeReleaseTag(%q) unexpectedly succeeded", bad)
		}
	}

	for _, tc := range []struct {
		a, b   string
		want   int
		wantOK bool
	}{
		{"0.1.3", "0.2.0", -1, true},
		{"v0.2.0", "0.2.0", 0, true},
		{"0.2.1", "0.2.0", 1, true},
		{"0.2.0-rc.1", "0.2.0", -1, true},
		{"0.2.0-rc.2", "0.2.0-rc.1", 1, true},
		{"0.2.0-rc.10", "0.2.0-rc.2", 1, true},
		{"1.0.0--1", "1.0.0-1", 1, true},
		{"dev", "0.2.0", 0, false},
		{"0.2.0", "dev", 0, false},
	} {
		got, ok := CompareSemver(tc.a, tc.b)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("CompareSemver(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestDetectInstallManager(t *testing.T) {
	for _, tc := range []struct {
		raw, resolved, want string
	}{
		{"/opt/homebrew/bin/app", "/opt/homebrew/Caskroom/app/0.1.3/app", "homebrew"},
		{"/usr/local/bin/app", "/usr/local/Caskroom/app/0.1.3/app", "homebrew"},
		{"/home/linuxbrew/.linuxbrew/bin/app", "/home/linuxbrew/.linuxbrew/Cellar/app/0.1.3/bin/app", "homebrew"},
		{"/opt/homebrew/bin/app", "/opt/homebrew/bin/app", "homebrew"},
		{"/home/me/.local/bin/app", "/home/me/.local/bin/app", ""},
		{"/usr/local/bin/app", "/usr/local/bin/app", ""},
	} {
		if got := DetectInstallManager(tc.raw, tc.resolved); got != tc.want {
			t.Errorf("DetectInstallManager(%q, %q) = %q, want %q", tc.raw, tc.resolved, got, tc.want)
		}
	}
}
