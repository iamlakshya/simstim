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

func TestVocabularyAccessorsReturnDefensiveCopies(t *testing.T) {
	doors := ValidDoors()
	if len(doors) == 0 || !IsValidDoor(doors[0]) {
		t.Fatalf("ValidDoors() = %v", doors)
	}
	origDoor := doors[0]
	doors[0] = "mutated"
	if ValidDoors()[0] != origDoor || IsValidDoor("mutated") {
		t.Fatal("mutating ValidDoors() leaked into package vocabulary")
	}

	logDoors := PolicyLogDoors()
	if len(logDoors) == 0 || !ValidPolicyLogDoor(logDoors[0]) {
		t.Fatalf("PolicyLogDoors() = %v", logDoors)
	}
	origLogDoor := logDoors[0]
	logDoors[0] = "mutated"
	if PolicyLogDoors()[0] != origLogDoor || ValidPolicyLogDoor("mutated") {
		t.Fatal("mutating PolicyLogDoors() leaked into package vocabulary")
	}

	kinds := WatchEventKinds()
	if len(kinds) == 0 || !IsWatchEventKind(kinds[0]) {
		t.Fatalf("WatchEventKinds() = %v", kinds)
	}
	origKind := kinds[0]
	kinds[0] = "mutated"
	if WatchEventKinds()[0] != origKind || IsWatchEventKind("mutated") {
		t.Fatal("mutating WatchEventKinds() leaked into package vocabulary")
	}
}
