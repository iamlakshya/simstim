//go:build linux

package jail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMemFileRejectsPreSealModificationAndRepeatedEINVAL(t *testing.T) {
	t.Run("modification between Write and sealing is rejected after sealing", func(t *testing.T) {
		orig := []byte(`{"target_path":"/usr/bin/vmm","skip_seccomp":false}`)
		tampered := []byte(`{"target_path":"/usr/bin/vmm","skip_seccomp":true} `)

		var tamperedOK bool
		f, err := memFileWith("jail-config", orig, unix.MemfdCreate, func(mf *os.File) {
			// Simulate a same-UID attacker opening /proc/<pid>/fd/<n> O_RDWR
			// after Write and before F_ADD_SEALS to disable confinement.
			procFD := fmt.Sprintf("/proc/self/fd/%d", mf.Fd())
			afd, oerr := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0)
			if oerr != nil {
				t.Errorf("attacker open pre-seal memfd: %v", oerr)
				return
			}
			defer unix.Close(afd)
			if n, werr := unix.Pwrite(afd, tampered, 0); werr != nil || n != len(tampered) {
				t.Errorf("attacker pwrite pre-seal memfd: n=%d err=%v", n, werr)
				return
			}
			tamperedOK = true
		})
		if f != nil {
			_ = f.Close()
		}
		if !tamperedOK {
			t.Fatal("test setup failed to modify memfd before sealing")
		}
		if err == nil {
			t.Fatal("memFileWith returned tampered sealed memfd; must verify contents after sealing")
		}
		if !strings.Contains(err.Error(), "did not match") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want mismatch error and Try: hint", err.Error())
		}
	})

	t.Run("repeated EINVAL fails closed without returning an unsealed memfd", func(t *testing.T) {
		var seenFlags []int
		f, err := memFileWith("jail-config", []byte(`{"ok":true}`), func(_ string, flags int) (int, error) {
			seenFlags = append(seenFlags, flags)
			return -1, unix.EINVAL
		}, nil)
		if f != nil {
			_ = f.Close()
		}
		if err == nil {
			t.Fatal("memFileWith succeeded after repeated EINVAL; must fail closed")
		}
		if !strings.Contains(err.Error(), "sealed memfd") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want sealed memfd error and Try: hint", err.Error())
		}
		if len(seenFlags) != 2 {
			t.Fatalf("memfd_create calls = %d (%v), want exactly 2 (never unsealed third attempt)", len(seenFlags), seenFlags)
		}
		for i, fl := range seenFlags {
			if fl&unix.MFD_ALLOW_SEALING == 0 {
				t.Fatalf("call %d flags 0x%x omitted MFD_ALLOW_SEALING", i, fl)
			}
		}
	})

	t.Run("returned MemFile carries all integrity seals and refuses chmod+O_RDWR", func(t *testing.T) {
		payload := []byte(`{"target_path":"/usr/bin/true","skip_seccomp":false}`)
		f, err := MemFile("jail-config", payload)
		if err != nil {
			t.Fatalf("MemFile: %v", err)
		}
		defer f.Close()

		seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
		if err != nil {
			t.Fatalf("F_GET_SEALS: %v", err)
		}
		if seals&requiredMemfdSeals != requiredMemfdSeals {
			t.Fatalf("seals = 0x%x, want all of 0x%x", seals, requiredMemfdSeals)
		}
		if probeFD, perr := unix.MemfdCreate("probe-noexec-seal", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL); perr == nil {
			_ = unix.Close(probeFD)
			if seals&unix.F_SEAL_EXEC == 0 {
				t.Fatalf("seals = 0x%x, want F_SEAL_EXEC when MFD_NOEXEC_SEAL is supported", seals)
			}
		}

		// Even after chmod 0700 and opening O_RDWR via /proc/self/fd, F_SEAL_WRITE
		// and F_SEAL_SHRINK refuse every mutation with EPERM.
		procFD := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
		_ = unix.Chmod(procFD, 0o700)
		if afd, oerr := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0); oerr == nil {
			defer unix.Close(afd)
			if _, werr := unix.Pwrite(afd, []byte("X"), 0); !errors.Is(werr, unix.EPERM) {
				t.Fatalf("pwrite on sealed MemFile after chmod 0700 = %v, want EPERM", werr)
			}
			if terr := unix.Ftruncate(afd, 0); !errors.Is(terr, unix.EPERM) {
				t.Fatalf("ftruncate on sealed MemFile after chmod 0700 = %v, want EPERM", terr)
			}
		}
	})
}

func TestJailStageExecRejectsDumpableAndChmodWriterAttack(t *testing.T) {
	payload := []byte("#!/bin/sh\necho JAIL_VERIFIED_OK\n")
	sum := sha256.Sum256(payload)
	binFD := makeTestSealedMemfd(t, "test-bin", payload, true)
	defer binFD.Close()

	t.Run("dumpable process without fs-verity fails closed", func(t *testing.T) {
		ops := defaultStageExecOps()
		ops.getDumpable = func() (int, error) { return 1, nil }
		ops.enableVerity = func(uintptr) error { return unix.EOPNOTSUPP }

		rf, err := stageUnlinkedExecFromFD(binFD, []string{t.TempDir()}, int64(len(payload)), sum[:], ops)
		if rf != nil {
			_ = rf.Close()
		}
		if err == nil {
			t.Fatal("stageUnlinkedExecFromFD succeeded in dumpable process without fs-verity")
		}
		if !strings.Contains(err.Error(), "fs-verity") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want fs-verity/dumpable explanation and Try: hint", err.Error())
		}
	})

	t.Run("chmod 0700 + retained O_RDWR writer attack fails closed on fs-verity ETXTBSY", func(t *testing.T) {
		var attackerFD = -1
		defer func() {
			if attackerFD >= 0 {
				_ = unix.Close(attackerFD)
			}
		}()

		ops := defaultStageExecOps()
		ops.getDumpable = func() (int, error) { return 1, nil }
		ops.afterOpenWFD = func(wfd int) {
			procFD := fmt.Sprintf("/proc/self/fd/%d", wfd)
			if err := unix.Chmod(procFD, 0o700); err != nil {
				t.Errorf("attacker chmod 0700: %v", err)
			}
			afd, err := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Errorf("attacker open O_RDWR: %v", err)
			} else {
				attackerFD = afd
			}
			_ = unix.Chmod(procFD, 0o500)
		}
		ops.enableVerity = func(uintptr) error {
			if attackerFD >= 0 {
				return unix.ETXTBSY
			}
			return nil
		}

		rf, err := stageUnlinkedExecFromFD(binFD, []string{t.TempDir()}, int64(len(payload)), sum[:], ops)
		if rf != nil {
			_ = rf.Close()
		}
		if err == nil {
			t.Fatal("stageUnlinkedExecFromFD succeeded while attacker retained O_RDWR writer")
		}
		if !strings.Contains(err.Error(), "another writer") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want concurrent-writer refusal and Try: hint", err.Error())
		}
	})

	t.Run("attacker mutating bytes before fs-verity enable is caught by post-verity SHA-256", func(t *testing.T) {
		var attackerFD = -1
		defer func() {
			if attackerFD >= 0 {
				_ = unix.Close(attackerFD)
			}
		}()

		ops := defaultStageExecOps()
		ops.getDumpable = func() (int, error) { return 1, nil }
		ops.afterOpenWFD = func(wfd int) {
			procFD := fmt.Sprintf("/proc/self/fd/%d", wfd)
			_ = unix.Chmod(procFD, 0o700)
			if afd, err := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0); err == nil {
				attackerFD = afd
			}
		}
		ops.enableVerity = func(uintptr) error {
			if attackerFD >= 0 {
				_, _ = unix.Pwrite(attackerFD, []byte{payload[0] ^ 0xff}, 0)
				_ = unix.Close(attackerFD)
				attackerFD = -1
			}
			return nil
		}

		rf, err := stageUnlinkedExecFromFD(binFD, []string{t.TempDir()}, int64(len(payload)), sum[:], ops)
		if rf != nil {
			_ = rf.Close()
		}
		if err == nil {
			t.Fatal("stageUnlinkedExecFromFD accepted tampered bytes after fs-verity enable")
		}
		if !strings.Contains(err.Error(), "did not match") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want digest mismatch and Try: hint", err.Error())
		}
	})

	t.Run("bwrap rejects mutable non-verity O_TMPFILE target fd", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		dir := t.TempDir()
		dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		wfd, err := createAnonymousFile(dirfd, 0o500)
		_ = unix.Close(dirfd)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = unix.Write(wfd, payload)
		rfd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", wfd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		_ = unix.Close(wfd)
		if err != nil {
			t.Fatal(err)
		}
		unlinkedFile := os.NewFile(uintptr(rfd), "mutable-otmpfile")
		defer unlinkedFile.Close()

		d := defaultDeps()
		d.userns = func(context.Context, string) bool { return true }
		d.bwrapMemfdExec = func(context.Context, string) bool { return true }
		cmd, err := commandWithDeps(ctx, Spec{
			Argv:      []string{"/proc/self/fd/3"},
			Net:       NetNone,
			Seccomp:   ProfileVMM,
			Files:     []*os.File{unlinkedFile},
			BwrapPath: "/usr/bin/bwrap",
		}, d)
		if cmd != nil {
			CloseInternalFiles(cmd, 1)
		}
		if err == nil {
			t.Fatal("commandBwrap accepted mutable non-verity O_TMPFILE target fd")
		}
		if !strings.Contains(err.Error(), "fs-verity") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want fs-verity refusal and Try: hint", err.Error())
		}
	})

	t.Run("unsealed memfd target and unsealed RunExec config fd are refused", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rawFD, err := unix.MemfdCreate("unsealed-bin", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		if err != nil {
			t.Fatalf("MemfdCreate: %v", err)
		}
		unsealed := os.NewFile(uintptr(rawFD), "unsealed-bin")
		defer unsealed.Close()
		_, _ = unsealed.Write(payload)
		_, _ = unsealed.Seek(0, io.SeekStart)

		d := defaultDeps()
		d.userns = func(context.Context, string) bool { return true }
		d.bwrapMemfdExec = func(context.Context, string) bool { return true }
		cmd, err := commandWithDeps(ctx, Spec{
			Argv:      []string{"/proc/self/fd/3"},
			Net:       NetNone,
			Seccomp:   ProfileVMM,
			Files:     []*os.File{unsealed},
			BwrapPath: "/usr/bin/bwrap",
		}, d)
		if cmd != nil {
			CloseInternalFiles(cmd, 1)
		}
		if err == nil || !strings.Contains(err.Error(), "integrity seals") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("commandWithDeps(unsealed memfd) = %v, want missing integrity seals + Try:", err)
		}

		// Verify readSealedExecConfig refuses an unsealed config memfd too.
		dupCfg, err := unix.FcntlInt(unsealed.Fd(), unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			t.Fatal(err)
		}
		if _, rerr := readSealedExecConfig(dupCfg); rerr == nil || !strings.Contains(rerr.Error(), "unsealed config") {
			t.Fatalf("readSealedExecConfig(unsealed) = %v, want unsealed config refusal", rerr)
		}
	})
}

func runTestStageHold(args []string) {
	if err := runTestStageHoldErr(args); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
}

func runTestStageHoldErr(args []string) error {
	if len(args) != 1 {
		return errors.New("expected <stageDir>")
	}
	stageDir := args[0]
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_DUMPABLE=0: %w", err)
	}
	src := os.NewFile(3, "sealed-bin")
	if src == nil {
		return errors.New("missing fd 3")
	}
	defer src.Close()
	sz, shaHex, err := hashAndSizeFD(src)
	if err != nil {
		return fmt.Errorf("hashAndSizeFD: %w", err)
	}
	wantSHA := make([]byte, 32)
	if _, err := fmt.Sscanf(shaHex, "%x", &wantSHA); err != nil {
		return fmt.Errorf("parse sha: %w", err)
	}
	ops := defaultStageExecOps()
	ops.enableVerity = func(uintptr) error { return unix.EOPNOTSUPP }
	rf, err := stageUnlinkedExecFromFD(src, []string{stageDir}, sz, wantSHA, ops)
	if err != nil {
		return fmt.Errorf("stageUnlinkedExecFromFD: %w", err)
	}
	defer rf.Close()

	fmt.Printf("READY %d\n", rf.Fd())
	_ = os.Stdout.Sync()

	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')

	if err := reverifyStagedExecFD(rf, sz, wantSHA); err != nil {
		return fmt.Errorf("reverifyStagedExecFD: %w", err)
	}
	execPath := fmt.Sprintf("/proc/self/fd/%d", rf.Fd())
	if err := unix.Exec(execPath, []string{execPath, "/proc/self/fd/4"}, os.Environ()); err != nil {
		return fmt.Errorf("exec: %w", err)
	}
	return nil
}

func collectDescendantPIDs(pid int) []int {
	out := []int{pid}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if err != nil {
		return out
	}
	for _, field := range strings.Fields(string(b)) {
		if k, err := strconv.Atoi(field); err == nil && k > 0 {
			out = append(out, collectDescendantPIDs(k)...)
		}
	}
	return out
}

func TestJailNonDumpableStageBlocksSameUIDProcFDAttack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("same-UID non-root /proc/<pid>/fd isolation requires non-root euid")
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	catBytes := buildTestCatELF(t)

	for _, tc := range []struct {
		name    string
		inBwrap bool
	}{
		{name: "direct_no_userns", inBwrap: false},
		{name: "inside_bwrap_userns", inBwrap: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			binFD := makeTestSealedMemfd(t, "hold-bin", catBytes, true)
			defer binFD.Close()
			dataFD := makeTestSealedMemfd(t, "hold-data", []byte("HOLD_VERIFIED_OK\n"), true)
			defer dataFD.Close()

			var cmd *exec.Cmd
			if tc.inBwrap {
				bwrapPath, err := exec.LookPath("bwrap")
				if err != nil || !probeUserNS(ctx, bwrapPath) {
					t.Skip("bwrap userns unavailable on this host")
				}
				args, err := buildBwrapArgsWithFS(Spec{
					Argv:    []string{selfExe, testStageHoldSubcmd, "/tmp"},
					Net:     NetNone,
					Seccomp: ProfileVMM,
				}, -1, false, defaultJailFS)
				if err != nil {
					t.Fatalf("buildBwrapArgsWithFS: %v", err)
				}
				cmd = exec.CommandContext(ctx, bwrapPath, args...)
			} else {
				cmd = exec.CommandContext(ctx, selfExe, testStageHoldSubcmd, t.TempDir())
			}
			cmd.ExtraFiles = []*os.File{binFD, dataFD}

			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("start child: %v", err)
			}
			defer func() {
				_ = stdin.Close()
				_ = cmd.Wait()
			}()

			reader := bufio.NewReader(stdout)
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read READY line: %v (stderr=%q)", err, stderr.String())
			}
			var stagedFD int
			if _, err := fmt.Sscanf(strings.TrimSpace(line), "READY %d", &stagedFD); err != nil || stagedFD < 3 {
				t.Fatalf("bad READY line %q (err=%v, stderr=%q)", line, err, stderr.String())
			}

			// Find the leaf holder PID in the host PID namespace.
			pids := collectDescendantPIDs(cmd.Process.Pid)
			holderPID := pids[len(pids)-1]
			fdDir := fmt.Sprintf("/proc/%d/fd", holderPID)
			if _, err := os.ReadDir(fdDir); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("ReadDir(%s) = %v, want permission denied on non-dumpable holder", fdDir, err)
			}
			procFD := fmt.Sprintf("/proc/%d/fd/%d", holderPID, stagedFD)
			if err := unix.Chmod(procFD, 0o700); !errors.Is(err, unix.EACCES) {
				t.Fatalf("Chmod(%s, 0700) = %v, want EACCES on non-dumpable holder", procFD, err)
			}
			if afd, err := unix.Open(procFD, unix.O_RDWR|unix.O_CLOEXEC, 0); err == nil {
				_ = unix.Close(afd)
				t.Fatalf("Open(%s, O_RDWR) succeeded on non-dumpable holder", procFD)
			} else if !errors.Is(err, unix.EACCES) {
				t.Fatalf("Open(%s, O_RDWR) = %v, want EACCES on non-dumpable holder", procFD, err)
			}

			_, _ = stdin.Write([]byte("go\n"))
			_ = stdin.Close()

			rest, _ := io.ReadAll(reader)
			if err := cmd.Wait(); err != nil {
				t.Fatalf("child exec failed: %v\nstderr: %s", err, stderr.String())
			}
			if string(rest) != "HOLD_VERIFIED_OK\n" {
				t.Fatalf("child output = %q, want HOLD_VERIFIED_OK\\n", string(rest))
			}
		})
	}
}
