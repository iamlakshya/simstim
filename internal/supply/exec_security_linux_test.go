//go:build linux

package supply

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func buildTinyTestELF(t *testing.T, marker string) []byte {
	t.Helper()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "tiny-elf")
	src := fmt.Sprintf("package main\nimport \"fmt\"\nfunc main() { fmt.Print(%q) }\n", marker)
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build tiny ELF: %v\n%s", err, out)
	}
	b, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestHelperNonDumpableOpenVerified runs inside a child subprocess spawned by
// TestOpenVerifiedNonDumpableBlocksSameUIDProcFDAttack. It clears
// PR_SET_DUMPABLE, stages an executable O_TMPFILE|O_EXCL copy via
// openVerifiedWithCopyOps, reports "<pid> <fd>" on stdout, waits for stdin EOF
// so the parent (same-UID attacker) can probe /proc/<pid>/fd/<fd>, and then
// executes the verified descriptor.
func TestHelperNonDumpableOpenVerified(t *testing.T) {
	storePath := os.Getenv("TEST_NONDUMP_STORE")
	if storePath == "" {
		return
	}
	stagingDir := os.Getenv("TEST_NONDUMP_STAGE")
	wantSHA := os.Getenv("TEST_NONDUMP_SHA")
	wantSize, err := strconv.ParseInt(os.Getenv("TEST_NONDUMP_SIZE"), 10, 64)
	if err != nil {
		t.Fatalf("bad size: %v", err)
	}

	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatalf("PR_SET_DUMPABLE=0: %v", err)
	}

	noVerity := fsverityIOOps{
		measure: func(uintptr) (string, error) { return "", ErrNoFSVerity },
		enable:  func(uintptr) error { return unix.EOPNOTSUPP },
	}
	ops := defaultVerifiedCopyOps()
	ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
	ops.fallbackDirs = func(string) []string { return []string{stagingDir} }

	vf, err := openVerifiedWithCopyOps(storePath, VerifiedSpec{
		Name:   "VMM",
		SHA256: wantSHA,
		Size:   wantSize,
	}, noVerity, ops)
	if err != nil {
		t.Fatalf("openVerifiedWithCopyOps(non-dumpable): %v", err)
	}
	defer vf.Close()

	fmt.Printf("READY %d %d\n", os.Getpid(), vf.File.Fd())
	_ = os.Stdout.Sync()

	// Wait for parent attacker probes to complete.
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')

	run := exec.Command("/proc/self/fd/3")
	run.ExtraFiles = []*os.File{vf.File}
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("exec verified staged fd: %v\n%s", err, out)
	}
	fmt.Printf("EXEC %s\n", string(out))
}

func TestOpenVerifiedRejectsChmodWriterAttackAndRequiresImmutabilityOrNonDumpable(t *testing.T) {
	payload := buildTinyTestELF(t, "VERIFIED_ONLY_OK")
	dir := t.TempDir()
	storePath := filepath.Join(dir, "vmm")
	if err := os.WriteFile(storePath, payload, 0o555); err != nil {
		t.Fatal(err)
	}
	spec := VerifiedSpec{
		Name:     "VMM",
		HostName: "my-vps",
		SHA256:   testSHA(payload),
		Size:     int64(len(payload)),
	}

	t.Run("dumpable process without fs-verity fails closed instead of returning mutable O_TMPFILE", func(t *testing.T) {
		noVerity := fsverityIOOps{
			measure: func(uintptr) (string, error) { return "", ErrNoFSVerity },
			enable:  func(uintptr) error { return unix.EOPNOTSUPP },
		}
		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{t.TempDir()} }
		ops.getDumpable = func() (int, error) { return 1, nil }

		vf, err := openVerifiedWithCopyOps(storePath, spec, noVerity, ops)
		if vf != nil {
			_ = vf.Close()
		}
		if err == nil {
			t.Fatal("openVerifiedWithCopyOps succeeded in a dumpable process without fs-verity; must fail closed")
		}
		msg := err.Error()
		if !strings.Contains(msg, "fs-verity") || !strings.Contains(msg, "Try:") {
			t.Fatalf("err = %q, want fs-verity/dumpable explanation and Try: hint", msg)
		}
	})

	t.Run("chmod 0700 + retained O_RDWR writer attack fails closed on fs-verity ETXTBSY", func(t *testing.T) {
		var attackerWriterFD = -1
		defer func() {
			if attackerWriterFD >= 0 {
				_ = unix.Close(attackerWriterFD)
			}
		}()

		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{t.TempDir()} }
		ops.getDumpable = func() (int, error) { return 1, nil }
		ops.openTmpfile = func(dirfd int, mode uint32) (int, error) {
			wfd, err := createAnonymousExecFile(dirfd, mode)
			if err != nil {
				return -1, err
			}
			// Simulate the exact Codex Finding 1 attacker: chmod the anonymous
			// inode via /proc/<pid>/fd/<wfd> to 0700, open an independent
			// O_RDWR descriptor, restore mode 0500, and retain the writer.
			procFD := fmt.Sprintf("/proc/self/fd/%d", wfd)
			if cerr := unix.Chmod(procFD, 0o700); cerr != nil {
				t.Errorf("attacker chmod 0700: %v", cerr)
			}
			afd, oerr := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0)
			if oerr != nil {
				t.Errorf("attacker open O_RDWR: %v", oerr)
			} else {
				attackerWriterFD = afd
			}
			_ = unix.Chmod(procFD, 0o500)
			return wfd, nil
		}

		// Real kernel FS_IOC_ENABLE_VERITY calls deny_write_access() and returns
		// ETXTBSY whenever any process retains an O_RDWR descriptor.
		verityOps := fsverityIOOps{
			measure: func(uintptr) (string, error) { return "", ErrNoFSVerity },
			enable: func(uintptr) error {
				if attackerWriterFD >= 0 {
					return unix.ETXTBSY
				}
				return nil
			},
		}
		vf, err := openVerifiedWithCopyOps(storePath, spec, verityOps, ops)
		if vf != nil {
			_ = vf.Close()
		}
		if err == nil {
			t.Fatal("openVerifiedWithCopyOps succeeded while attacker retained O_RDWR writer; must fail closed")
		}
		if !strings.Contains(err.Error(), "another writer") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want concurrent-writer refusal and Try: hint", err.Error())
		}
	})

	t.Run("attacker mutating bytes before fs-verity enable is caught by post-verity SHA-256 check", func(t *testing.T) {
		var attackerWriterFD = -1
		defer func() {
			if attackerWriterFD >= 0 {
				_ = unix.Close(attackerWriterFD)
			}
		}()

		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{t.TempDir()} }
		ops.getDumpable = func() (int, error) { return 1, nil }
		ops.openTmpfile = func(dirfd int, mode uint32) (int, error) {
			wfd, err := createAnonymousExecFile(dirfd, mode)
			if err != nil {
				return -1, err
			}
			procFD := fmt.Sprintf("/proc/self/fd/%d", wfd)
			_ = unix.Chmod(procFD, 0o700)
			afd, oerr := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0)
			if oerr == nil {
				attackerWriterFD = afd
			}
			return wfd, nil
		}

		// Attacker overwrites byte 0 and closes writer just before FS_IOC_ENABLE_VERITY
		// succeeds; post-verity SHA-256 check must reject with digest_mismatch.
		verityOps := fsverityIOOps{
			measure: func(uintptr) (string, error) { return "", ErrNoFSVerity },
			enable: func(uintptr) error {
				if attackerWriterFD >= 0 {
					_, _ = unix.Pwrite(attackerWriterFD, []byte{payload[0] ^ 0xff}, 0)
					_ = unix.Close(attackerWriterFD)
					attackerWriterFD = -1
				}
				return nil
			},
		}
		vf, err := openVerifiedWithCopyOps(storePath, spec, verityOps, ops)
		if vf != nil {
			_ = vf.Close()
		}
		if !IsDigestMismatch(err) {
			t.Fatalf("err = %v, want DigestMismatchError", err)
		}
	})

	t.Run("fs-verity on staged O_TMPFILE succeeds in dumpable process and restores mode 0500", func(t *testing.T) {
		wantFSV := strings.Repeat("a", 64)
		specWithFSV := spec
		specWithFSV.FSVerity = wantFSV

		var enableCalled bool
		var measureCalls int
		verityOps := fsverityIOOps{
			measure: func(uintptr) (string, error) {
				measureCalls++
				if measureCalls == 1 {
					return "", ErrNoFSVerity // store file lacks fs-verity
				}
				return wantFSV, nil // staged O_TMPFILE has fs-verity enabled
			},
			enable: func(uintptr) error {
				enableCalled = true
				return nil
			},
		}
		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(string, int) (int, error) { return -1, unix.EACCES }
		ops.fallbackDirs = func(string) []string { return []string{t.TempDir()} }
		ops.getDumpable = func() (int, error) { return 1, nil }

		vf, err := openVerifiedWithCopyOps(storePath, specWithFSV, verityOps, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps(staged fs-verity): %v", err)
		}
		defer vf.Close()
		if !enableCalled || measureCalls != 2 {
			t.Fatalf("enableCalled=%v measureCalls=%d, want true and 2", enableCalled, measureCalls)
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(vf.File.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Nlink != 0 || st.Mode&0o777 != 0o500 {
			t.Fatalf("staged verity fd nlink=%d mode=0%o, want nlink=0 mode=0500", st.Nlink, st.Mode&0o777)
		}
	})

	t.Run("AllowNonExecMemfd returns immutable sealed memfd under vm.memfd_noexec=2", func(t *testing.T) {
		noVerity := fsverityIOOps{measure: func(uintptr) (string, error) { return "", ErrNoFSVerity }}
		ops := defaultVerifiedCopyOps()
		ops.memfdCreate = func(name string, flags int) (int, error) {
			if flags&unix.MFD_EXEC != 0 {
				return -1, unix.EACCES
			}
			return unix.MemfdCreate(name, flags)
		}
		specNonExec := spec
		specNonExec.AllowNonExecMemfd = true

		vf, err := openVerifiedWithCopyOps(storePath, specNonExec, noVerity, ops)
		if err != nil {
			t.Fatalf("openVerifiedWithCopyOps(AllowNonExecMemfd): %v", err)
		}
		defer vf.Close()
		if vf.Mode != VerifySealedMemfd {
			t.Fatalf("Mode = %q, want %q", vf.Mode, VerifySealedMemfd)
		}
		const wantSeals = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
		seals, err := unix.FcntlInt(vf.File.Fd(), unix.F_GET_SEALS, 0)
		if err != nil || seals&wantSeals != wantSeals {
			t.Fatalf("seals = 0x%x (err=%v), want 0x%x", seals, err, wantSeals)
		}
		// Even after chmod 0700 and opening O_RDWR via /proc/self/fd, F_SEAL_WRITE
		// and F_SEAL_SHRINK refuse every mutation with EPERM.
		procFD := fmt.Sprintf("/proc/self/fd/%d", vf.File.Fd())
		_ = unix.Chmod(procFD, 0o700)
		if afd, oerr := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0); oerr == nil {
			defer unix.Close(afd)
			if _, werr := unix.Pwrite(afd, []byte("X"), 0); !errors.Is(werr, unix.EPERM) {
				t.Fatalf("pwrite on sealed memfd after chmod 0700 = %v, want EPERM", werr)
			}
			if terr := unix.Ftruncate(afd, 0); !errors.Is(terr, unix.EPERM) {
				t.Fatalf("ftruncate on sealed memfd after chmod 0700 = %v, want EPERM", terr)
			}
		}
	})

	t.Run("pre-seal memfd tampering is rejected by post-seal SHA-256 verification", func(t *testing.T) {
		noVerity := fsverityIOOps{measure: func(uintptr) (string, error) { return "", ErrNoFSVerity }}
		ops := defaultVerifiedCopyOps()
		ops.beforeSeal = func(f *os.File) {
			_, _ = unix.Pwrite(int(f.Fd()), []byte{payload[0] ^ 0xff}, 0)
		}
		vf, err := openVerifiedWithCopyOps(storePath, spec, noVerity, ops)
		if vf != nil {
			_ = vf.Close()
		}
		if !IsDigestMismatch(err) {
			t.Fatalf("err = %v, want DigestMismatchError after pre-seal tampering", err)
		}
	})
}

func TestOpenVerifiedNonDumpableBlocksSameUIDProcFDAttack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("same-UID non-root /proc/<pid>/fd isolation requires non-root euid")
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	payload := buildTinyTestELF(t, "NONDUMP_EXEC_OK")
	dir := t.TempDir()
	storePath := filepath.Join(dir, "vmm")
	if err := os.WriteFile(storePath, payload, 0o555); err != nil {
		t.Fatal(err)
	}
	stagingDir := t.TempDir()

	cmd := exec.Command(selfExe, "-test.run=^TestHelperNonDumpableOpenVerified$", "-test.v")
	cmd.Env = append(os.Environ(),
		"TEST_NONDUMP_STORE="+storePath,
		"TEST_NONDUMP_STAGE="+stagingDir,
		"TEST_NONDUMP_SHA="+testSHA(payload),
		"TEST_NONDUMP_SIZE="+strconv.Itoa(len(payload)),
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	scanner := bufio.NewScanner(stdout)
	var childPID, childFD int
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "READY ") {
			if _, serr := fmt.Sscanf(line, "READY %d %d", &childPID, &childFD); serr != nil {
				t.Fatalf("parse READY line %q: %v", line, serr)
			}
			break
		}
	}
	if childPID <= 0 || childFD < 3 {
		t.Fatalf("child failed to report READY (pid=%d fd=%d)", childPID, childFD)
	}

	// Same-UID attacker probes against non-dumpable child's /proc/<pid>/fd.
	fdDir := fmt.Sprintf("/proc/%d/fd", childPID)
	if _, err := os.ReadDir(fdDir); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("ReadDir(%s) = %v, want permission denied (PR_SET_DUMPABLE=0)", fdDir, err)
	}
	procFD := fmt.Sprintf("/proc/%d/fd/%d", childPID, childFD)
	if err := unix.Chmod(procFD, 0o700); !errors.Is(err, unix.EACCES) {
		t.Fatalf("Chmod(%s, 0700) = %v, want EACCES", procFD, err)
	}
	if afd, err := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0); err == nil {
		_ = unix.Close(afd)
		t.Fatalf("Open(%s, O_RDWR) succeeded on non-dumpable child", procFD)
	} else if !errors.Is(err, unix.EACCES) {
		t.Fatalf("Open(%s, O_RDWR) = %v, want EACCES", procFD, err)
	}

	_, _ = stdin.Write([]byte("go\n"))
	_ = stdin.Close()

	var gotExec string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "EXEC ") {
			gotExec = strings.TrimPrefix(line, "EXEC ")
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child exited with error: %v", err)
	}
	if gotExec != "NONDUMP_EXEC_OK" {
		t.Fatalf("child exec output = %q, want NONDUMP_EXEC_OK", gotExec)
	}
}
