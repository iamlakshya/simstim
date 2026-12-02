package microvm

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestGuestMemoryMiB(t *testing.T) {
	if _, err := GuestMemoryMiB(api.MinMemoryMax - 1); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("GuestMemoryMiB(below min) = %v, want error with Try hint", err)
	}
	if got, err := GuestMemoryMiB(api.MinMemoryMax); err != nil || got != 256 {
		t.Fatalf("GuestMemoryMiB(256 MiB) = (%d, %v), want (256, nil)", got, err)
	}
	if got, err := GuestMemoryMiB(api.MinMemoryMax + 1); err != nil || got != 257 {
		t.Fatalf("GuestMemoryMiB(256 MiB + 1B) = (%d, %v), want (257, nil)", got, err)
	}
}
