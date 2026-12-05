package main

import "testing"

func TestPreferFirecrackerForKernel(t *testing.T) {
	cases := []struct {
		release string
		want    bool
	}{
		{"5.10.220-1", true},
		{"6.1.120+deb12-amd64", true},
		{"6.6.50-lts", false},
		{"6.8.0-45-generic", false},
		{"6.12.118+deb13-cloud-amd64", false},
		{"6.18.62-generic", false}, // chv wins on 6.18 (spec 21.5)
		{"", false},
	}
	for _, tc := range cases {
		if got := preferFirecrackerForKernel(tc.release); got != tc.want {
			t.Errorf("preferFirecrackerForKernel(%q) = %v, want %v", tc.release, got, tc.want)
		}
	}
}
