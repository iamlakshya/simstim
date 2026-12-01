package api

import (
	"testing"
	"time"
)

func TestParseRunDuration(t *testing.T) {
	good := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"  ", 0},
		{"30s", 30 * time.Second},
		{"4h", 4 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"0.5d", 12 * time.Hour},
	}
	for _, tc := range good {
		got, err := ParseRunDuration(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseRunDuration(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}

	bad := []string{
		"0s",
		"-5m",
		"0d",
		"-1d",
		"4000d",
		"NaNd",
		"nand",
		"+NaNd",
		"Infd",
		"+Infd",
		"-Infd",
		"1e-20d",
		"1e-30d",
		"bogus",
	}
	for _, in := range bad {
		if got, err := ParseRunDuration(in); err == nil {
			t.Errorf("ParseRunDuration(%q) = (%v, nil), want error", in, got)
		}
	}
}
