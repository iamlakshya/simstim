package host

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

// The memory cap of sessions (decision 0024). Each session may use the host's
// memory minus a reserve for the system. All sessions together may use the
// same, through their slice.

const (
	mib = 1 << 20
	gib = 1 << 30
	// reserveMargin is kept on top of the tiers, as GKE keeps one for its
	// eviction threshold.
	reserveMargin = 100 * mib
)

// reserveTiers are the shares of a node's memory that GKE keeps for the
// system, each for up to a size of memory. The last, of size 0, takes the
// rest.
// https://docs.cloud.google.com/kubernetes-engine/docs/concepts/plan-node-sizes
var reserveTiers = []struct{ size, percent int64 }{
	{4 * gib, 25}, {4 * gib, 20}, {8 * gib, 10}, {112 * gib, 6}, {0, 2},
}

// MemTotal returns the host's memory in bytes, from /proc/meminfo, or 0 when
// it cannot be read.
func MemTotal() int64 { return meminfoBytes("MemTotal:") }

// swapTotal returns the host's swap in bytes, from /proc/meminfo, or 0 when
// the host has none or it cannot be read.
func swapTotal() int64 { return meminfoBytes("SwapTotal:") }

// meminfoBytes reads the line of /proc/meminfo that starts with key, such
// as "MemTotal:", in bytes. It is 0 when the line cannot be read.
func meminfoBytes(key string) int64 {
	f, err := os.Open(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), key); ok {
			v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB"))
			n, _ := strconv.ParseInt(v, 10, 64)
			return n * 1024
		}
	}
	return 0
}

// MemoryReserve is the memory that a host with total bytes keeps for the
// system. It is GKE's tiers, or 255 MiB below 1 GiB, and a margin of 100 MiB.
func MemoryReserve(total int64) int64 {
	if total < gib {
		return 255*mib + reserveMargin
	}
	r, left := int64(0), total
	for _, t := range reserveTiers {
		part := left
		if t.size > 0 {
			part = min(part, t.size)
		}
		r += part * t.percent / 100
		left -= part
	}
	return r + reserveMargin
}

// memoryMaxFor is DefaultMemoryMax on a host with total bytes of memory. It
// is total minus the reserve, but never less than half of total. It is
// rounded down to a whole MiB, and it is 0, no cap, when total is not known.
func memoryMaxFor(total int64) int64 {
	if total <= 0 {
		return 0
	}
	return max(total-MemoryReserve(total), total/2) / mib * mib
}

// DefaultMemoryMax is the default memory cap of a session, and the limit of
// all sessions together: the host's memory minus MemoryReserve. It is read
// again at each start, so a VM that was made larger gets a larger cap.
func DefaultMemoryMax() int64 { return memoryMaxFor(MemTotal()) }

// sessionMemoryMax is the cap of a session that asked for asked bytes. It is
// the host's default when the session asked for 0. It is never more than
// the limit of all sessions together, which the slice enforces anyway.
func sessionMemoryMax(asked int64) int64 {
	limit := DefaultMemoryMax()
	if asked <= 0 || (limit > 0 && asked > limit) {
		return limit
	}
	return asked
}

// checkMemoryMax refuses a cap that a session asks for below the smallest,
// MinMemoryMax. 0 asks for the host's default, and less than 0 (MemoryAuto)
// too, where a size would apply otherwise.
func checkMemoryMax(asked int64) error {
	if asked > 0 && asked < api.MinMemoryMax {
		return UserError("memory_max", fmt.Sprintf("a memory cap of %d MiB is below the smallest, 256 MiB", asked/mib),
			"Ask for 256M or more, or for auto.")
	}
	return nil
}

func runSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...).CombinedOutput() //nolint:gosec // G702: args are fixed systemctl flags and validated unit names
	if err != nil {
		return out, fmt.Errorf("systemctl --user %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

// systemctl runs `systemctl --user` with args. Tests replace it.
var systemctl = runSystemctl

// systemctlReplaced reports whether a test replaced systemctl.
func systemctlReplaced() bool {
	return reflect.ValueOf(systemctl).Pointer() != reflect.ValueOf(runSystemctl).Pointer()
}

// userManagerCgroup is the user's systemd manager in the cgroup tree.
func userManagerCgroup() string {
	uid := os.Getuid()
	return filepath.Join(cgroupRoot, "user.slice", fmt.Sprintf("user-%d.slice", uid), fmt.Sprintf("user@%d.service", uid))
}

// memoryDelegated reports whether the user's manager has the memory
// controller of cgroup v2. Without it, as on cgroup v1, no memory cap holds.
func memoryDelegated() bool {
	b, err := os.ReadFile(filepath.Join(userManagerCgroup(), "cgroup.controllers"))
	return err == nil && strings.Contains(string(b), "memory")
}

// sliceCgroup is the sessions' slice in the cgroup tree. It exists while the
// slice runs.
func sliceCgroup() string { return filepath.Join(userManagerCgroup(), brand.Slice) }

// sliceBytes reads a number of bytes from one of the running slice's files,
// such as memory.max. ok is false when the slice does not run, or when the
// file holds no number, as memory.max holds "max" for no limit.
func sliceBytes(file string) (n int64, ok bool) {
	b, err := os.ReadFile(filepath.Join(sliceCgroup(), file))
	if err != nil {
		return 0, false
	}
	n, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// sliceLimitArgs are the arguments of `systemctl --user` that put limit on
// the sessions' slice. set-property applies it at once to a running slice.
// It also stores it in a drop-in under ~/.config/systemd/user.control/, so
// it holds after a reboot and for a slice that does not run yet. A slice
// unit file would need a daemon-reload of the whole user manager. systemd
// would undo a write to the cgroup's memory.max.
func sliceLimitArgs(limit int64) []string {
	return []string{"set-property", brand.Slice, "MemoryMax=" + strconv.FormatInt(limit, 10)}
}

// limitSessions puts limit on the sessions' slice, so that all sessions
// together stay below it. When the running slice already has it, it reads
// one file and stops, so it is cheap to call at each start. It does nothing
// where no memory cap holds. It never sets a limit below what the running
// sessions use together, since the kernel would then stop one of them. It
// says so instead, and a later start sets the limit once they use less.
func limitSessions(limit int64) error {
	return limitSessionsContext(context.Background(), limit)
}

func limitSessionsContext(ctx context.Context, limit int64) error {
	if limit <= 0 {
		return nil
	}
	have, haveOK := sliceBytes("memory.max")
	if haveOK && have == limit {
		return nil
	}
	if !memoryDelegated() {
		return nil
	}
	if used, ok := sliceBytes("memory.current"); ok && used > limit {
		return fmt.Errorf("the sessions use %s together, more than the new limit of %s, so a later start sets it", mibText(used), mibText(limit))
	}
	before := "none"
	if haveOK && have > 0 {
		before = strconv.FormatInt(have, 10)
	}
	_ = RecordFootprint(FootprintEntry{Kind: FootprintSlice, Target: brand.Slice, Before: before})
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := systemctl(sctx, sliceLimitArgs(limit)...); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sliceLimit is the MemoryMax that systemd has for the sessions' slice, from
// its unit and drop-ins, or 0 for none.
func sliceLimit() int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := systemctl(ctx, "show", brand.Slice, "-p", "MemoryMax", "--value")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n
}

// warnSession writes a warning, with its details as key and value pairs,
// to the log of session id, where a failed start and the host doctor look.
// It writes through the log's turnover, as the holder does.
func warnSession(id, msg string, args ...any) {
	l, err := openHolderLog(paths.HolderLog(id), holderLogMax)
	if err != nil {
		return
	}
	defer l.Close()
	newHolderLog(l, nil).Warn(msg, args...)
}

// sessionsMemoryCheck is the host doctor's line about the memory of all
// sessions together: what they may use, the reserve, and the host's swap.
// The caller checks that the memory controller is delegated first.
func sessionsMemoryCheck() Check {
	total, want := MemTotal(), DefaultMemoryMax()
	if want <= 0 {
		return Check{ID: "memory-for-sessions", Name: "memory for sessions", Detail: "the host's memory is not known, so sessions have no memory cap"}
	}
	c := sliceMemoryCheck(total, want)
	c.Detail += ". " + swapText(swapTotal())
	return c
}

// swapText says how much swap the host has. Sessions run with
// MemorySwapMax=0 (decision 0008), so swap never gives them more room.
func swapText(n int64) string {
	if n <= 0 {
		return "Swap: none, and swap would not give sessions more room"
	}
	return "Swap: " + gibText(n) + ", which does not give sessions more room"
}

// sliceMemoryCheck compares the limit of the sessions' slice with want, the
// limit that a host with total bytes of memory gives them.
func sliceMemoryCheck(total, want int64) Check {
	c := Check{ID: "memory-for-sessions", Name: "memory for sessions", OK: true,
		Detail: fmt.Sprintf("sessions may use %s together, and %s is kept for the system", gibText(want), gibText(total-want))}
	if !exists(sliceCgroup()) {
		// The next start sets the limit, also after the host was resized.
		if sliceLimit() != want {
			c.Detail += ", from the next start"
		}
		return c
	}
	have, _ := sliceBytes("memory.max")
	used, _ := sliceBytes("memory.current")
	switch {
	case have == want:
	case used > want:
		c.OK = false
		c.Detail = fmt.Sprintf("the sessions use %s together, more than the %s they may use, so their limit waits", mibText(used), mibText(want))
		c.Fix = "a later start sets the limit once the sessions use less. To set it sooner, delete a session you do not need."
	default:
		c.OK = false
		c.Detail = fmt.Sprintf("sessions may use %s together, not %s", limitText(have), gibText(want))
		c.Fix = "systemctl --user set-property " + brand.Slice + " MemoryMax=" + strconv.FormatInt(want, 10)
	}
	return c
}

// AgentMemoryChecks are the host doctor's lines about the memory that the
// installed agents ask for, from their docs (agents.Agent.Memory). That is a
// system requirement for the machine, so each line compares it with total,
// the host's memory, and fails when the host has less. Each line also shows
// limit, a session's default cap here. installed maps each agent kind on the
// host to its path. An agent whose docs name no memory gets no line.
func AgentMemoryChecks(installed map[string]string, total, limit int64) []Check {
	if total <= 0 {
		return nil
	}
	var out []Check
	for _, a := range agents.All() {
		if a.Memory <= 0 || installed[a.Kind] == "" {
			continue
		}
		c := Check{ID: "agent-memory-" + a.Kind, Name: a.Title + " memory", OK: total >= a.Memory,
			Detail: fmt.Sprintf("its docs ask for %s of RAM: this host has %s, and a session may use %s", gbText(a.Memory), gibText(total), gibText(limit))}
		if !c.OK {
			c.Detail = fmt.Sprintf("its docs ask for %s of RAM: this host has only %s, and a session may use %s", gbText(a.Memory), gibText(total), gibText(limit))
			c.Fix = fmt.Sprintf("give the host at least %s (%s) of memory. Swap does not count, because sessions do not use it. "+
				"See docs/how-to/memory.md.", gbText(a.Memory), gibText(a.Memory))
		}
		out = append(out, c)
	}
	return out
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// gibText is a size in GiB, to a tenth: "2.9 GiB".
func gibText(n int64) string { return fmt.Sprintf("%.1f GiB", float64(n)/gib) }

// gbText is a size in GB, as agents' docs give memory: "4 GB".
func gbText(n int64) string {
	return strconv.FormatFloat(float64(n)/agents.GB, 'f', -1, 64) + " GB"
}

// mibText is a size in whole MiB, for sizes that are close: "2972 MiB".
func mibText(n int64) string { return strconv.FormatInt(n/mib, 10) + " MiB" }

// limitText is a slice's limit: a size, or "all the host's memory" for none.
func limitText(n int64) string {
	if n <= 0 {
		return "all the host's memory"
	}
	return gibText(n)
}

// memoryCurrent reads the memory that the unit of a session uses now.
func memoryCurrent(unit string) int64 {
	if unit == "" {
		return 0
	}
	uid := os.Getuid()
	p := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/%s/%s/memory.current", uid, uid, brand.Slice, unit)
	b, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}
