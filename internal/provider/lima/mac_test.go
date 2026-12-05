package lima

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestCheckMacHost(t *testing.T) {
	origOS, origArch, origVer := goos, goarch, macOSVersionFunc
	t.Cleanup(func() { goos, goarch, macOSVersionFunc = origOS, origArch, origVer })

	goos, goarch = "linux", "amd64"
	var ue *client.UserError
	if err := CheckMacHost(context.Background()); !errors.As(err, &ue) || ue.Code != "not_mac" {
		t.Errorf("linux = %v, want not_mac", err)
	}

	goos, goarch = "darwin", "amd64"
	if err := CheckMacHost(context.Background()); !errors.As(err, &ue) || ue.Code != "mac_unsupported" || !strings.HasSuffix(ue.Hint, ".") {
		t.Errorf("intel mac = %+v, want mac_unsupported with trailing full stop", err)
	}

	goos, goarch = "darwin", "arm64"
	macOSVersionFunc = func(context.Context) (string, error) { return "14.7.2", nil }
	if err := CheckMacHost(context.Background()); !errors.As(err, &ue) || ue.Code != "mac_unsupported" || !strings.HasSuffix(ue.Hint, ".") {
		t.Errorf("macOS 14 = %+v, want mac_unsupported with trailing full stop", err)
	}

	for _, ver := range []string{"15.0", "26.2"} {
		macOSVersionFunc = func(context.Context) (string, error) { return ver, nil }
		if err := CheckMacHost(context.Background()); err != nil {
			t.Errorf("macOS %s = %v, want nil", ver, err)
		}
	}
}

func TestMacResources(t *testing.T) {
	origHW := macHardwareFunc
	t.Cleanup(func() { macHardwareFunc = origHW })

	cases := []struct {
		totalCPUs int
		totalGiB  int64
		wantCPUs  int
		wantGiB   int
	}{
		{11, 18, 5, 8},
		{8, 16, 3, 7},
		{8, 8, 3, 3},
		{14, 36, 6, 17},
	}
	for _, tc := range cases {
		macHardwareFunc = func(context.Context) (int, int64, error) {
			return tc.totalCPUs, tc.totalGiB << 30, nil
		}
		cpus, mem, err := MacResources(context.Background())
		if err != nil || cpus != tc.wantCPUs || mem != tc.wantGiB {
			t.Errorf("MacResources(%d, %dGiB) = (%d, %d, %v), want (%d, %d, nil)",
				tc.totalCPUs, tc.totalGiB, cpus, mem, err, tc.wantCPUs, tc.wantGiB)
		}
	}
	probeErr := errors.New("boom")
	macHardwareFunc = func(context.Context) (int, int64, error) { return 0, 0, probeErr }
	if cpus, mem, err := MacResources(context.Background()); cpus != DefaultCPUs || mem != DefaultMemoryGiB || !errors.Is(err, probeErr) {
		t.Errorf("MacResources error fallback = (%d, %d, %v), want defaults with probeErr", cpus, mem, err)
	}
	macHardwareFunc = func(context.Context) (int, int64, error) { return 0, 16 << 30, nil }
	if cpus, mem, err := MacResources(context.Background()); cpus != DefaultCPUs || mem != DefaultMemoryGiB || err == nil {
		t.Errorf("MacResources zero-cpu fallback = (%d, %d, %v), want defaults with error", cpus, mem, err)
	}
}
