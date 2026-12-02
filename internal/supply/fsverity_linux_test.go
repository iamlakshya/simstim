//go:build linux

package supply

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestEnableFSVerityWithZeroFinalModeRestoresReadOnlyPerm(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		enableErr error
		wantOK    bool
		wantErr   error
	}{
		{"success", nil, true, nil},
		{"unsupported", unix.ENOTSUP, false, ErrFSVerityUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "asset.bin")
			if err := os.WriteFile(p, []byte("immutable-asset"), 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o444); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o600) })

			ok, err := enableFSVerityWith(p, 0, fsverityIOOps{
				enable: func(uintptr) error { return tc.enableErr },
			})
			if ok != tc.wantOK || !errors.Is(err, tc.wantErr) {
				t.Fatalf("enableFSVerityWith = (%v, %v), want (%v, %v)", ok, err, tc.wantOK, tc.wantErr)
			}
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != 0o444 {
				t.Fatalf("file mode after finalMode=0 = %04o, want 0444", got)
			}
		})
	}
}
