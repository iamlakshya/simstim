//go:build linux

package supply

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenVerifiedSealedMemfdCopyAndTamperResistance(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Repeat([]byte("VERIFIED-VMM-PAYLOAD-"), 512)
	storePath := filepath.Join(dir, "vmm")
	if err := os.WriteFile(storePath, payload, 0o555); err != nil {
		t.Fatal(err)
	}

	spec := VerifiedSpec{
		Name:     "VMM",
		HostName: "my-vps",
		SHA256:   testSHA(payload),
		FSVerity: FSVerityDigestBytes(payload),
		Size:     int64(len(payload)),
	}

	// Inject ErrNoFSVerity so this always exercises the sealed memfd copy path.
	vf, err := openVerifiedWith(storePath, spec, fsverityIOOps{
		measure: func(uintptr) (string, error) { return "", ErrNoFSVerity },
	})
	if err != nil {
		t.Fatalf("openVerifiedWith(memfd): %v", err)
	}
	defer vf.Close()

	if vf.Mode != VerifySealedMemfd {
		t.Fatalf("Mode = %q, want %q", vf.Mode, VerifySealedMemfd)
	}
	if vf.Digest != spec.SHA256 || vf.Size != spec.Size {
		t.Fatalf("VerifiedFile = %+v, want digest=%s size=%d", vf, spec.SHA256, spec.Size)
	}

	// Verify all four required seals are set on the memfd.
	seals, err := unix.FcntlInt(vf.File.Fd(), unix.F_GET_SEALS, 0)
	if err != nil {
		t.Fatalf("F_GET_SEALS: %v", err)
	}
	const wantSeals = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
	if seals&wantSeals != wantSeals {
		t.Fatalf("seals = 0x%x, want all of 0x%x", seals, wantSeals)
	}

	// Writing to or truncating the sealed copy must fail with EPERM.
	if _, err := vf.File.Write([]byte("X")); !errors.Is(err, unix.EPERM) {
		t.Fatalf("write to sealed memfd = %v, want EPERM", err)
	}
	if err := vf.File.Truncate(0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("truncate sealed memfd = %v, want EPERM", err)
	}

	// Mutating the store file in place AND renaming another file over storePath
	// after OpenVerified must change nothing read from the verified descriptor.
	if err := os.Chmod(storePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storePath, bytes.Repeat([]byte("EVIL"), 200), 0o644); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "evil-vmm")
	if err := os.WriteFile(replacement, []byte("RENAMED-EVIL"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, storePath); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(vf.File)
	if err != nil {
		t.Fatalf("read verified memfd: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("sealed memfd bytes changed after store mutation/rename")
	}
}

func TestOpenVerifiedRejectsOneByteLongerWrongDigestAndSymlink(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("exact-runtime-bytes-0123456789")
	spec := VerifiedSpec{
		Name:     "VMM",
		HostName: "my-vps",
		SHA256:   testSHA(payload),
		Size:     int64(len(payload)),
	}
	noVerity := fsverityIOOps{measure: func(uintptr) (string, error) { return "", ErrNoFSVerity }}

	t.Run("one byte longer fails with digest_mismatch", func(t *testing.T) {
		p := filepath.Join(dir, "long")
		if err := os.WriteFile(p, append(append([]byte(nil), payload...), '!'), 0o555); err != nil {
			t.Fatal(err)
		}
		vf, err := openVerifiedWith(p, spec, noVerity)
		if vf != nil {
			_ = vf.Close()
		}
		var dm *DigestMismatchError
		if !errors.As(err, &dm) || dm.Code != CodeDigestMismatch {
			t.Fatalf("err = %v, want DigestMismatchError(%s)", err, CodeDigestMismatch)
		}
		if !strings.Contains(dm.Msg, "VMM") || !strings.Contains(dm.Msg, "my-vps") || !strings.Contains(dm.Hint, "host upgrade my-vps") {
			t.Fatalf("unexpected DigestMismatchError: %+v", dm)
		}
	})

	t.Run("one bit flipped fails with digest_mismatch", func(t *testing.T) {
		bad := append([]byte(nil), payload...)
		bad[5] ^= 0x01
		p := filepath.Join(dir, "flipped")
		if err := os.WriteFile(p, bad, 0o555); err != nil {
			t.Fatal(err)
		}
		vf, err := openVerifiedWith(p, spec, noVerity)
		if vf != nil {
			_ = vf.Close()
		}
		if !IsDigestMismatch(err) {
			t.Fatalf("err = %v, want DigestMismatchError", err)
		}
	})

	t.Run("one byte shorter fails with digest_mismatch", func(t *testing.T) {
		p := filepath.Join(dir, "short")
		if err := os.WriteFile(p, payload[:len(payload)-1], 0o555); err != nil {
			t.Fatal(err)
		}
		vf, err := openVerifiedWith(p, spec, noVerity)
		if vf != nil {
			_ = vf.Close()
		}
		if !IsDigestMismatch(err) {
			t.Fatalf("err = %v, want DigestMismatchError", err)
		}
	})

	t.Run("symlink is refused", func(t *testing.T) {
		realPath := filepath.Join(dir, "real")
		if err := os.WriteFile(realPath, payload, 0o555); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(dir, "link")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}
		vf, err := openVerifiedWith(linkPath, spec, noVerity)
		if vf != nil {
			_ = vf.Close()
		}
		if err == nil {
			t.Fatal("expected symlink open to fail under O_NOFOLLOW")
		}
	})
}

func TestFSVerityPathInjectedIoctlsAndModeHandling(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Repeat([]byte("KERNEL-BYTES"), 512)
	storePath := filepath.Join(dir, "kernel")
	// Start already read-only in the store (0444) to test temporary owner write bit.
	if err := os.WriteFile(storePath, payload, 0o444); err != nil {
		t.Fatal(err)
	}

	var sawWritableDuringEnable bool
	var sawReadOnlyFD bool
	enabled, err := enableFSVerityWith(storePath, 0o444, fsverityIOOps{
		enable: func(fd uintptr) error {
			fi, serr := os.Stat(storePath)
			if serr == nil && fi.Mode().Perm()&0o200 != 0 {
				sawWritableDuringEnable = true
			}
			flags, ferr := unix.FcntlInt(fd, unix.F_GETFL, 0)
			if ferr == nil && flags&unix.O_ACCMODE == unix.O_RDONLY {
				sawReadOnlyFD = true
			}
			return nil
		},
	})
	if err != nil || !enabled {
		t.Fatalf("enableFSVerityWith = (%v, %v), want (true, nil)", enabled, err)
	}
	if !sawWritableDuringEnable {
		t.Fatal("EnableFSVerity did not temporarily add owner write bit for existing read-only store file")
	}
	if !sawReadOnlyFD {
		t.Fatal("EnableFSVerity did not invoke FS_IOC_ENABLE_VERITY on an O_RDONLY descriptor")
	}
	fi, err := os.Stat(storePath)
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("mode after EnableFSVerity = %v, %v; want 0444", fi, err)
	}
	// Opening for writing after EnableFSVerity must fail (0444 read-only mode).
	if wf, werr := os.OpenFile(storePath, os.O_WRONLY, 0); werr == nil {
		_ = wf.Close()
		t.Fatal("open for writing succeeded on read-only fs-verity store file")
	}

	// Unsupported filesystem (ENOTSUP) leaves file intact at finalMode.
	vmmPath := filepath.Join(dir, "vmm")
	if err := os.WriteFile(vmmPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, err = enableFSVerityWith(vmmPath, 0o555, fsverityIOOps{
		enable: func(uintptr) error { return unix.ENOTSUP },
	})
	if enabled || !errors.Is(err, ErrFSVerityUnsupported) {
		t.Fatalf("ENOTSUP enableFSVerityWith = (%v, %v), want (false, ErrFSVerityUnsupported)", enabled, err)
	}
	if fi, serr := os.Stat(vmmPath); serr != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("vmm mode after ENOTSUP = %v, %v; want 0555", fi, serr)
	}

	// Matching FS_IOC_MEASURE_VERITY returns VerifyFSVerity pointing directly at the store inode.
	wantFSV := FSVerityDigestBytes(payload)
	spec := VerifiedSpec{
		Name:     "guest kernel",
		HostName: "my-vps",
		SHA256:   testSHA(payload),
		FSVerity: wantFSV,
		Size:     int64(len(payload)),
	}
	vf, err := openVerifiedWith(storePath, spec, fsverityIOOps{
		measure: func(uintptr) (string, error) { return wantFSV, nil },
	})
	if err != nil {
		t.Fatalf("openVerifiedWith(fsverity): %v", err)
	}
	defer vf.Close()
	if vf.Mode != VerifyFSVerity || vf.Digest != wantFSV {
		t.Fatalf("VerifiedFile = %+v, want Mode=%s Digest=%s", vf, VerifyFSVerity, wantFSV)
	}
	if flags, ferr := unix.FcntlInt(vf.File.Fd(), unix.F_GETFL, 0); ferr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatalf("fs-verity fd access mode = 0x%x (err=%v), want O_RDONLY", flags, ferr)
	}

	// Renaming another file over storePath after open changes nothing read from vf.File.
	evil := filepath.Join(dir, "evil-kernel")
	if err := os.WriteFile(evil, []byte("EVIL-KERNEL"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(evil, storePath); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(vf.File)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fs-verity fd bytes changed after rename (err=%v len=%d)", err, len(got))
	}

	// Mismatched FS_IOC_MEASURE_VERITY fails closed with DigestMismatchError.
	badVF, err := openVerifiedWith(storePath, spec, fsverityIOOps{
		measure: func(uintptr) (string, error) { return strings.Repeat("0", 64), nil },
	})
	if badVF != nil {
		_ = badVF.Close()
	}
	if !IsDigestMismatch(err) {
		t.Fatalf("mismatched fs-verity err = %v, want DigestMismatchError", err)
	}
}

func TestRejectsFIFOWithoutHanging(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "hang.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	assertRejectsPromptly := func(name string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%s accepted FIFO, want regular-file error", name)
			}
			if !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("%s error = %v, want regular-file rejection", name, err)
			}
		case <-time.After(500 * time.Millisecond):
			// Unblock the reader so the test process exits cleanly.
			if w, err := os.OpenFile(fifoPath, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
				_ = w.Close()
			}
			<-done
			t.Fatalf("%s hung opening FIFO without O_NONBLOCK", name)
		}
	}

	assertRejectsPromptly("OpenReadOnlyNoFollow", func() error {
		f, err := OpenReadOnlyNoFollow(fifoPath)
		if f != nil {
			_ = f.Close()
		}
		return err
	})
	assertRejectsPromptly("enableFSVerityWith", func() error {
		_, err := enableFSVerityWith(fifoPath, 0o444, fsverityIOOps{
			enable: func(uintptr) error { return nil },
		})
		return err
	})
	assertRejectsPromptly("LoadTrustedRoot", func() error {
		_, _, err := LoadTrustedRoot(fifoPath)
		return err
	})
}

func TestDigestMismatchHintRejectsInvalidHostNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		host string
		want string
	}{
		{"my-vps", "host upgrade my-vps"},
		{"box_1.local", "host upgrade box_1.local"},
		{"-foo", "host upgrade <host>"},
		{"bad host", "host upgrade <host>"},
		{"bad;id", "host upgrade <host>"},
		{"", "host upgrade <host>"},
	} {
		err := newDigestMismatchError(VerifiedSpec{Name: "VMM", HostName: tc.host}, "size mismatch")
		if !strings.HasSuffix(err.Hint, tc.want) {
			t.Errorf("host %q: Hint = %q, want suffix %q", tc.host, err.Hint, tc.want)
		}
	}
}
