//go:build linux

package supply

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	// Root bypasses file mode bits via CAP_DAC_OVERRIDE.
	if os.Geteuid() != 0 {
		if wf, werr := os.OpenFile(storePath, os.O_WRONLY, 0); werr == nil {
			_ = wf.Close()
			t.Fatal("open for writing succeeded on read-only fs-verity store file")
		}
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

func TestOpenVerifiedMemfdFlagsAndKernelFallbacks(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("verified-runtime-payload-bytes")
	storePath := filepath.Join(dir, "runtime")
	if err := os.WriteFile(storePath, payload, 0o555); err != nil {
		t.Fatal(err)
	}
	noVerity := fsverityIOOps{measure: func(uintptr) (string, error) { return "", ErrNoFSVerity }}

	t.Run("executable spec requests MFD_EXEC and stays executable", func(t *testing.T) {
		var sawFlags []int
		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(name string, flags int) (int, error) {
			sawFlags = append(sawFlags, flags)
			return unix.MemfdCreate(name, flags)
		}
		vf, err := openVerifiedWithCopyOps(storePath, VerifiedSpec{
			Name:   "VMM",
			SHA256: testSHA(payload),
			Size:   int64(len(payload)),
		}, noVerity, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps: %v", err)
		}
		defer vf.Close()
		if len(sawFlags) == 0 || sawFlags[0]&unix.MFD_EXEC == 0 {
			t.Fatalf("first MemfdCreate flags = %v, want MFD_EXEC set", sawFlags)
		}
		if vf.Mode != VerifySealedMemfd {
			t.Fatalf("Mode = %q, want %q", vf.Mode, VerifySealedMemfd)
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(vf.File.Fd()), &st); err != nil {
			t.Fatalf("fstat: %v", err)
		}
		if st.Mode&0o111 == 0 {
			t.Fatalf("executable memfd mode = 0%o, want execute bit set", st.Mode)
		}
	})

	t.Run("NoExec spec requests MFD_NOEXEC_SEAL and succeeds even when MFD_EXEC is denied", func(t *testing.T) {
		var sawFlags []int
		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(name string, flags int) (int, error) {
			sawFlags = append(sawFlags, flags)
			if flags&unix.MFD_EXEC != 0 {
				return -1, unix.EACCES
			}
			return unix.MemfdCreate(name, flags)
		}
		vf, err := openVerifiedWithCopyOps(storePath, VerifiedSpec{
			Name:   "guest kernel",
			SHA256: testSHA(payload),
			Size:   int64(len(payload)),
			NoExec: true,
		}, noVerity, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps(NoExec): %v", err)
		}
		defer vf.Close()
		if len(sawFlags) == 0 || sawFlags[0]&unix.MFD_NOEXEC_SEAL == 0 {
			t.Fatalf("first MemfdCreate flags = %v, want MFD_NOEXEC_SEAL set", sawFlags)
		}
		if vf.Mode != VerifySealedMemfd {
			t.Fatalf("Mode = %q, want %q", vf.Mode, VerifySealedMemfd)
		}
	})

	t.Run("older kernel EINVAL falls back cleanly without MFD_EXEC or MFD_NOEXEC_SEAL", func(t *testing.T) {
		for _, noExec := range []bool{false, true} {
			var calls int
			ops := defaultVerifiedCopyOps()
			ops.memfdCreate = func(name string, flags int) (int, error) {
				calls++
				if flags&(unix.MFD_EXEC|unix.MFD_NOEXEC_SEAL) != 0 {
					return -1, unix.EINVAL
				}
				return unix.MemfdCreate(name, flags)
			}
			vf, err := openVerifiedWithCopyOps(storePath, VerifiedSpec{
				Name:   "runtime",
				SHA256: testSHA(payload),
				Size:   int64(len(payload)),
				NoExec: noExec,
			}, noVerity, ops)
			if err != nil {
				t.Fatalf("noExec=%v: openVerifiedWithCopyOps: %v", noExec, err)
			}
			_ = vf.Close()
			if calls != 2 {
				t.Fatalf("noExec=%v: memfdCreate calls = %d, want 2", noExec, calls)
			}
		}
	})

	t.Run("non-executable memfd returned for executable spec falls back to unlinked file when non-dumpable", func(t *testing.T) {
		execDir := t.TempDir()
		ops := defaultVerifiedCopyOps()
		ops.getDumpable = func() (int, error) { return 0, nil }
		ops.memfdCreate = func(name string, flags int) (int, error) {
			// Simulate a kernel that strips execute bits (for example vm.memfd_noexec=1).
			return unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
		}
		ops.fallbackDirs = func(string) []string { return []string{execDir} }
		vf, err := openVerifiedWithCopyOps(storePath, VerifiedSpec{
			Name:   "VMM",
			SHA256: testSHA(payload),
			Size:   int64(len(payload)),
		}, noVerity, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps: %v", err)
		}
		defer vf.Close()
		if vf.Mode != VerifyUnlinkedFile {
			t.Fatalf("Mode = %q, want %q", vf.Mode, VerifyUnlinkedFile)
		}
	})
}

func TestOpenVerifiedUnlinkedExecutableFallbackAndTamperResistance(t *testing.T) {
	dir := t.TempDir()
	// Build a tiny static ELF so we can prove real execve("/proc/self/fd/3")
	// succeeds without ETXTBSY on the verified unlinked descriptor.
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "tiny-vmm")
	if err := os.WriteFile(srcPath, []byte("package main\nimport \"fmt\"\nfunc main() { fmt.Print(\"UNLINKED_EXEC_OK\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, srcPath)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build tiny ELF: %v\n%s", err, out)
	}
	payload, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}

	spec := VerifiedSpec{
		Name:     "VMM",
		HostName: "my-vps",
		SHA256:   testSHA(payload),
		Size:     int64(len(payload)),
	}
	noVerity := fsverityIOOps{measure: func(uintptr) (string, error) { return "", ErrNoFSVerity }}

	t.Run("EACCES memfd falls back to mode-0500 unlinked executable file", func(t *testing.T) {
		noexecDir := t.TempDir()
		execDir := t.TempDir()
		storePath := filepath.Join(dir, "store-vmm")
		if err := os.WriteFile(storePath, payload, 0o555); err != nil {
			t.Fatal(err)
		}

		var noexecSt unix.Stat_t
		if err := unix.Stat(noexecDir, &noexecSt); err != nil {
			t.Fatal(err)
		}
		var skippedNoExec bool
		ops := defaultVerifiedCopyOps()
		ops.getDumpable = func() (int, error) { return 0, nil }
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{noexecDir, execDir} }
		ops.fstatfsFlags = func(fd int) (int64, error) {
			var st unix.Stat_t
			if ferr := unix.Fstat(fd, &st); ferr == nil && st.Dev == noexecSt.Dev && st.Ino == noexecSt.Ino {
				skippedNoExec = true
				return unix.ST_NOEXEC, nil
			}
			return fdStatfsFlags(fd)
		}

		vf, err := openVerifiedWithCopyOps(storePath, spec, noVerity, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps(unlinked fallback): %v", err)
		}
		defer vf.Close()
		if !skippedNoExec {
			t.Fatal("expected first noexec dir to be checked and skipped")
		}

		if vf.Mode != VerifyUnlinkedFile {
			t.Fatalf("Mode = %q, want %q", vf.Mode, VerifyUnlinkedFile)
		}
		if vf.Digest != spec.SHA256 || vf.Size != spec.Size {
			t.Fatalf("VerifiedFile = %+v, want digest=%s size=%d", vf, spec.SHA256, spec.Size)
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(vf.File.Fd()), &st); err != nil {
			t.Fatalf("fstat: %v", err)
		}
		if st.Nlink != 0 {
			t.Fatalf("nlink = %d, want 0", st.Nlink)
		}
		if st.Mode&0o777 != 0o500 {
			t.Fatalf("mode = 0%o, want 0500", st.Mode&0o777)
		}
		flags, err := unix.FcntlInt(vf.File.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
			t.Fatalf("access mode = 0x%x (err=%v), want O_RDONLY", flags, err)
		}
		if _, werr := vf.File.Write([]byte("X")); werr == nil {
			t.Fatal("write to read-only unlinked executable succeeded unexpectedly")
		}

		// Overwriting and renaming storePath must not affect the verified copy.
		if err := os.Chmod(storePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(storePath, []byte("EVIL"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Executing the unlinked descriptor via /proc/self/fd/3 must succeed with no ETXTBSY.
		run := exec.Command("/proc/self/fd/3")
		run.ExtraFiles = []*os.File{vf.File}
		out, err := run.CombinedOutput()
		if err != nil {
			t.Fatalf("exec /proc/self/fd/3 failed: %v\noutput: %s", err, out)
		}
		if string(out) != "UNLINKED_EXEC_OK" {
			t.Fatalf("exec output = %q, want UNLINKED_EXEC_OK", string(out))
		}
		// No leftover directory entries in execDir.
		entries, err := os.ReadDir(execDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("execDir has leftover entries: %v", entries)
		}
	})

	t.Run("unlinked fallback rejects tampered digest with DigestMismatchError", func(t *testing.T) {
		bad := append([]byte(nil), payload...)
		bad[0] ^= 0xff
		badPath := filepath.Join(dir, "bad-vmm")
		if err := os.WriteFile(badPath, bad, 0o555); err != nil {
			t.Fatal(err)
		}
		ops := defaultVerifiedCopyOps()
		ops.getDumpable = func() (int, error) { return 0, nil }
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{t.TempDir()} }
		vf, err := openVerifiedWithCopyOps(badPath, spec, noVerity, ops)
		if vf != nil {
			_ = vf.Close()
		}
		if !IsDigestMismatch(err) {
			t.Fatalf("err = %v, want DigestMismatchError", err)
		}
	})

	t.Run("all candidate dirs mounted noexec fails closed with Try hint", func(t *testing.T) {
		storePath := filepath.Join(dir, "noexec-vmm")
		if err := os.WriteFile(storePath, payload, 0o555); err != nil {
			t.Fatal(err)
		}
		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{t.TempDir()} }
		ops.fstatfsFlags = func(int) (int64, error) { return unix.ST_NOEXEC, nil }
		vf, err := openVerifiedWithCopyOps(storePath, spec, noVerity, ops)
		if vf != nil {
			_ = vf.Close()
		}
		if err == nil {
			t.Fatal("expected failure when all candidate dirs are noexec")
		}
		msg := err.Error()
		if !strings.Contains(msg, "noexec") || !strings.Contains(msg, "Try:") {
			t.Fatalf("err = %q, want noexec explanation and Try: hint", msg)
		}
	})
}

func watchDirInotify(t *testing.T, dir string, mask uint32) func() bool {
	t.Helper()
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("inotify_init1: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(ifd) })
	if _, err := unix.InotifyAddWatch(ifd, dir, mask); err != nil {
		t.Fatalf("inotify_add_watch(%s): %v", dir, err)
	}
	return func() bool {
		var buf [4096]byte
		n, rerr := unix.Read(ifd, buf[:])
		return rerr == nil && n > 0
	}
}

func TestOpenVerifiedRefusesWithoutOTmpfileAndBlocksSameUIDWriter(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "good-vmm")
	if err := os.WriteFile(srcPath, []byte("package main\nimport \"fmt\"\nfunc main() { fmt.Print(\"GOOD_VMM_ONLY\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, srcPath)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build good ELF: %v\n%s", err, out)
	}
	payload, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "store-vmm")
	if err := os.WriteFile(storePath, payload, 0o555); err != nil {
		t.Fatal(err)
	}

	spec := VerifiedSpec{
		Name:     "VMM",
		HostName: "my-vps",
		SHA256:   testSHA(payload),
		Size:     int64(len(payload)),
	}
	noVerity := fsverityIOOps{measure: func(uintptr) (string, error) { return "", ErrNoFSVerity }}

	t.Run("O_TMPFILE unsupported fails closed without creating a named file for a same-UID watcher", func(t *testing.T) {
		stagingDir := t.TempDir()
		sawInotify := watchDirInotify(t, stagingDir, unix.IN_CREATE|unix.IN_MOVED_TO)

		// Simulate a same-UID attacker polling stagingDir ready to open any
		// briefly exposed named file O_RDWR and retain a writer across unlink.
		stop := make(chan struct{})
		var (
			wg           sync.WaitGroup
			grabbedWrite atomic.Bool
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				entries, rerr := os.ReadDir(stagingDir)
				if rerr != nil {
					continue
				}
				for _, e := range entries {
					if f, oerr := os.OpenFile(filepath.Join(stagingDir, e.Name()), os.O_RDWR, 0); oerr == nil {
						grabbedWrite.Store(true)
						_ = f.Close()
						return
					}
				}
			}
		}()

		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{stagingDir} }
		ops.openTmpfile = func(int, uint32) (int, error) { return -1, unix.EOPNOTSUPP }

		vf, err := openVerifiedWithCopyOps(storePath, spec, noVerity, ops)
		close(stop)
		wg.Wait()
		if vf != nil {
			_ = vf.Close()
		}
		if err == nil {
			t.Fatal("openVerifiedWithCopyOps succeeded without O_TMPFILE; must fail closed instead of creating a named file")
		}
		msg := err.Error()
		if !strings.Contains(msg, "O_TMPFILE") || !strings.Contains(msg, "Try:") {
			t.Fatalf("err = %q, want O_TMPFILE explanation and Try: hint", msg)
		}
		if grabbedWrite.Load() {
			t.Fatal("same-UID attacker opened a writable named file in stagingDir")
		}
		if sawInotify() {
			t.Fatal("stagingDir saw IN_CREATE/IN_MOVED_TO event; named fallback must never create a directory entry")
		}
		entries, err := os.ReadDir(stagingDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("stagingDir entries = %v (err=%v), want empty", entries, err)
		}
	})

	t.Run("skips O_TMPFILE-unsupported dir and uses next O_TMPFILE dir with zero names and O_EXCL", func(t *testing.T) {
		unsupportedDir := t.TempDir()
		supportedDir := t.TempDir()
		sawUnsupported := watchDirInotify(t, unsupportedDir, unix.IN_CREATE|unix.IN_MOVED_TO)
		sawSupported := watchDirInotify(t, supportedDir, unix.IN_CREATE|unix.IN_MOVED_TO)

		var unsupportedSt unix.Stat_t
		if err := unix.Stat(unsupportedDir, &unsupportedSt); err != nil {
			t.Fatal(err)
		}
		ops := defaultVerifiedCopyOps()
		ops.getDumpable = func() (int, error) { return 0, nil }
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{unsupportedDir, supportedDir} }
		ops.openTmpfile = func(dirfd int, mode uint32) (int, error) {
			var st unix.Stat_t
			if ferr := unix.Fstat(dirfd, &st); ferr == nil && st.Dev == unsupportedSt.Dev && st.Ino == unsupportedSt.Ino {
				return -1, unix.EOPNOTSUPP
			}
			return createAnonymousExecFile(dirfd, mode)
		}

		vf, err := openVerifiedWithCopyOps(storePath, spec, noVerity, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps: %v", err)
		}
		defer vf.Close()
		if vf.Mode != VerifyUnlinkedFile {
			t.Fatalf("Mode = %q, want %q", vf.Mode, VerifyUnlinkedFile)
		}
		if sawUnsupported() || sawSupported() {
			t.Fatal("unexpected IN_CREATE/IN_MOVED_TO event on O_TMPFILE staging directory")
		}

		// Opening the returned descriptor for writing via /proc/self/fd must fail with EACCES.
		procPath := fmt.Sprintf("/proc/self/fd/%d", vf.File.Fd())
		if badFD, oerr := unix.Open(procPath, unix.O_RDWR|unix.O_CLOEXEC, 0); oerr == nil {
			_ = unix.Close(badFD)
			t.Fatal("open(/proc/self/fd/<rfd>, O_RDWR) succeeded; mode 0500 must refuse writers")
		} else if !errors.Is(oerr, unix.EACCES) {
			t.Fatalf("open(/proc/self/fd/<rfd>, O_RDWR) err = %v, want EACCES", oerr)
		}

		// O_EXCL must refuse linking the anonymous inode into a directory.
		if lerr := unix.Linkat(unix.AT_FDCWD, procPath, unix.AT_FDCWD, filepath.Join(supportedDir, "escaped"), unix.AT_SYMLINK_FOLLOW); lerr == nil {
			t.Fatal("linkat succeeded on O_TMPFILE|O_EXCL descriptor")
		}

		run := exec.Command("/proc/self/fd/3")
		run.ExtraFiles = []*os.File{vf.File}
		out, err := run.CombinedOutput()
		if err != nil {
			t.Fatalf("exec /proc/self/fd/3 failed: %v\n%s", err, out)
		}
		if string(out) != "GOOD_VMM_ONLY" {
			t.Fatalf("exec output = %q, want GOOD_VMM_ONLY", string(out))
		}
	})

	t.Run("mode-0500 O_TMPFILE|O_EXCL blocks external O_RDWR even while creator write fd is open", func(t *testing.T) {
		stagingDir := t.TempDir()
		dirfd, err := unix.Open(stagingDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		wfd, err := createAnonymousExecFile(dirfd, 0o500)
		_ = unix.Close(dirfd)
		if err != nil {
			t.Fatalf("createAnonymousExecFile: %v", err)
		}
		defer unix.Close(wfd)

		if _, err := unix.Write(wfd, []byte("verified-bytes")); err != nil {
			t.Fatalf("creator write to mode-0500 O_TMPFILE failed: %v", err)
		}
		procPath := fmt.Sprintf("/proc/self/fd/%d", wfd)
		for _, flags := range []int{unix.O_RDWR | unix.O_CLOEXEC, unix.O_WRONLY | unix.O_CLOEXEC} {
			if badFD, oerr := unix.Open(procPath, flags, 0); oerr == nil {
				_ = unix.Close(badFD)
				t.Fatalf("external open(%s, 0x%x) succeeded while write fd open; want EACCES", procPath, flags)
			} else if !errors.Is(oerr, unix.EACCES) {
				t.Fatalf("external open(%s, 0x%x) = %v, want EACCES", procPath, flags, oerr)
			}
		}
		if lerr := unix.Linkat(unix.AT_FDCWD, procPath, unix.AT_FDCWD, filepath.Join(stagingDir, "escaped"), unix.AT_SYMLINK_FOLLOW); lerr == nil {
			t.Fatal("linkat succeeded on live O_TMPFILE|O_EXCL write descriptor")
		}
	})
}
