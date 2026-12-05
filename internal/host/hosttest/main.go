package hosttest

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image/imagetest"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func applyTestHooks() func() {
	origDisk := supervisor.DefaultDiskUsageFunc
	origSync := host.SkipManifestSync
	origTick := host.HolderTickInterval

	// Keep harness-started supervisors independent of the test machine's free
	// disk percentage; guard tests pass an explicit supervisor.Options.DiskUsageFunc.
	supervisor.DefaultDiskUsageFunc = func(string) (int64, int64, bool) {
		return 50 << 30, 100 << 30, true
	}
	host.SkipManifestSync = true
	host.HolderTickInterval = 100 * time.Millisecond

	return func() {
		supervisor.DefaultDiskUsageFunc = origDisk
		host.SkipManifestSync = origSync
		host.HolderTickInterval = origTick
	}
}

// Main runs the tests, or acts as the host helper when the binary was
// started as one: "holder <id>", "hook <event> [args]", "git-op <op>" or
// "keytest". Call it from TestMain. The tests run in a home of their own
// (testhome), so no test reads or writes the user's real folders.
func Main(m *testing.M) {
	if handled := runHelperSubcommand(os.Args[1:]); handled {
		os.Exit(0)
	}
	done, err := testhome.Isolate()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	flag.Parse()
	// Child processes write their coverage where this binary writes its
	// own, so `go test -cover` counts the code that holders run too.
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		_ = os.Setenv("GOCOVERDIR", f.Value.String())
	}
	code := m.Run()
	imagetest.Cleanup()
	done()
	os.Exit(ExitCode(code))
}

func runHelperSubcommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "bridge":
		applyTestHooks()
		err := host.RunBridgeWithOptions(host.BridgeInput(os.Stdin, args[1:]), os.Stdout, host.BridgeOptions{
			WalledStoppedSFTP: supervisor.ServeStoppedSFTPWithCancel,
		})
		host.EndBridge()
		supervisor.WaitPendingCleanups()
		mustRun(err)
		return true
	case "wall-init":
		applyTestHooks()
		mustRun(guest.RunArgs(args[1:]))
		return true
	case jail.ExecSubcommand:
		mustRun(jail.RunExec(args[1:]))
		return true
	case "keytest":
		if len(args) == 1 {
			applyTestHooks()
			mustRun(host.KeyTest())
			return true
		}
		return false
	}
	if len(args) < 2 {
		return false
	}
	switch args[0] {
	case "holder", "supervise", "egress", "hook", "rm-as-caller", "git-op", "sftp", "ssh-exec", "dial-port", "pull-bundle":
		applyTestHooks()
	default:
		return false
	}
	switch args[0] {
	case "holder":
		mustRun(host.RunHolder(args[1]))
	case "supervise":
		err := supervisor.Run(args[1])
		supervisor.WaitPendingCleanups()
		mustRun(err)
	case "egress":
		mustRun(egress.Run(args[1]))
	case "hook":
		host.RunHook(args[1], args[2:])
	case "rm-as-caller":
		rmAsCaller(args[1:])
	case "git-op":
		mustRun(host.RunGitOp(args[1:], os.Stdin, os.Stdout))
	case "sftp":
		if len(args) >= 3 && args[1] == "--stage" {
			mustRun(host.RunStageSFTP(args[2], os.Stdin, os.Stdout))
		} else {
			mustRun(host.RunSFTP(args[1], os.Stdin, os.Stdout))
		}
	case "ssh-exec":
		mustRun(host.RunSSHExec(args[1], os.Stdin, os.Stdout))
	case "dial-port":
		mustRun(host.RunDialPort(args[1:], os.Stdin, os.Stdout))
	case "pull-bundle":
		err := host.RunPullBundle(args[1], os.Stdin, os.Stdout, supervisor.PullBundle)
		supervisor.WaitPendingCleanups()
		mustRun(err)
	}
	return true
}

func mustRun(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// rmAsCaller is a test's stand-in for a program that runs the helper's rm:
// "rm-as-caller <id> <manager namespace or none>". It prints its own view of
// its cgroup, waits for a line on stdin, then deletes session id as rm does,
// with its real cgroup and namespace, and the user manager's namespace from
// its argument. It prints the result, and exits.
func rmAsCaller(args []string) {
	if len(args) != 2 {
		os.Exit(2)
	}
	manager := args[1]
	if manager == "none" {
		manager = ""
	}
	host.CgroupNamespaces = func() (string, string, error) {
		self, err := os.Readlink("/proc/self/ns/cgroup")
		return self, manager, err
	}
	self, _ := os.ReadFile("/proc/self/cgroup")
	fmt.Printf("SELF %q\n", strings.TrimSpace(string(self)))
	_, _ = io.ReadAll(io.LimitReader(os.Stdin, 1))
	if _, err := host.Delete(args[0]); err != nil {
		fmt.Printf("RESULT %v\n", err)
	} else {
		fmt.Println("RESULT deleted")
	}
	os.Exit(0)
}

// ExitCode is the test binary's exit code for the code of its tests' run.
// A package whose test binary also stands in for a command, in a child,
// sets it: so a failed child says so with a code of its own.
var ExitCode = func(code int) int { return code }
