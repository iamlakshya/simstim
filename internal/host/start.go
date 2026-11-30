package host

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func expandHome(p string) string {
	if p == "" || p == "~" {
		h, _ := os.UserHomeDir()
		return h
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, rest)
	}
	return p
}

// startArgv wraps an agent's argv in a short sh script when something must
// show in the session's terminal before the agent: notes, then a hook, which
// gets vars in its environment and whose output is part of the session. A
// failing hook is reported with its exit code, and the agent starts anyway.
// The script then execs the agent, so the agent is the session's process.
func startArgv(argv []string, hook string, vars, notes []string) []string {
	return startArgvWithPipes(argv, hook, vars, notes, false, false)
}

// startArgvWithStatus is startArgv with an optional status pipe on fd 3.
func startArgvWithStatus(argv []string, hook string, vars, notes []string, statusFD bool) []string {
	return startArgvWithPipes(argv, hook, vars, notes, statusFD, false)
}

// startArgvWithPipes is startArgv with an optional status pipe on fd 3 and an
// optional setup-output pipe on fd 4. When statusFD is true and hook is
// non-empty, fd 3 is closed for the hook child itself so untrusted script code
// cannot write to or retain it; once the hook exits, the wrapper writes its
// numeric exit code to fd 3 and closes fd 3 before execing the agent. When
// outputFD is also true, the hook's stdout and stderr (and its start/exit
// banners) go to fd 4 while fd 4 is closed before execing the agent so no
// agent output can ever reach the setup log pipe.
func startArgvWithPipes(argv []string, hook string, vars, notes []string, statusFD, outputFD bool) []string {
	if hook == "" && len(notes) == 0 {
		return argv
	}
	var b strings.Builder
	for _, n := range notes {
		fmt.Fprintf(&b, "printf '%%s\\n\\n' %s; ", shellQuote(n))
	}
	label := brand.Name
	if hook != "" {
		name := shellQuote(brand.Name)
		if statusFD && outputFD {
			fmt.Fprintf(&b, `printf '[%%s: running %%s]\n' %s "$0" >&4; `, name)
			if len(vars) > 0 {
				b.WriteString(quoteVars(vars) + " ")
			}
			b.WriteString(`"$0" 1>&4 2>&4 3>&- 4>&-; s=$?; `)
			fmt.Fprintf(&b, `[ $s -eq 0 ] || printf '\n[%%s: %%s exited with %%s; the agent starts anyway]\n\n' %s "$0" $s >&4; `, name)
			b.WriteString(`exec 4>&-; printf '%s\n' "$s" >&3; exec 3>&-; `)
		} else {
			fmt.Fprintf(&b, `printf '[%%s: running %%s]\n' %s "$0"; `, name)
			if len(vars) > 0 {
				b.WriteString(quoteVars(vars) + " ")
			}
			if statusFD {
				b.WriteString(`"$0" 3>&-; s=$?; printf '%s\n' "$s" >&3; exec 3>&-; `)
			} else {
				b.WriteString(`"$0"; s=$?; `)
			}
			fmt.Fprintf(&b, `[ $s -eq 0 ] || printf '\n[%%s: %%s exited with %%s; the agent starts anyway]\n\n' %s "$0" $s; `, name)
		}
		label = hook
	}
	b.WriteString(`exec "$@"`)
	return append([]string{"/bin/sh", "-c", b.String(), label}, argv...)
}

// waitStarted waits until the holder has recorded its agent's start (or
// failure) in the manifest, and returns that manifest. The holder writes it
// after its socket answers, and later still when it first waits for secrets,
// so reading it at once would see, and could save over, the record of a
// session that has not started.
func waitStarted(id string, timeout time.Duration) *Manifest {
	deadline := time.Now().Add(timeout)
	for {
		m, err := LoadManifest(id)
		if err == nil && (m.Run.AgentPID != 0 || m.Status.State != StateStarting) {
			return m
		}
		if time.Now().After(deadline) {
			return m
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// startFailedMessage returns a non-empty explanation for a session that ended
// in StateErrored before recording an AgentPID. It prefers the manifest's own
// reason, then any ERROR line in logPath after from, then the exit code or
// signal, and finally a plain fallback so start_failed never returns an empty
// message.
func startFailedMessage(m *Manifest, logPath string, from int64) string {
	if m != nil {
		if r := strings.TrimSpace(m.Status.Reason); r != "" {
			return r
		}
	}
	if logPath != "" {
		if line := lastErrorLogLine(logPath, from); line != "" {
			return "the session did not start: " + logText(line)
		}
	}
	if m != nil {
		if m.Status.Signal != "" {
			return fmt.Sprintf("the session did not start (signal %s)", m.Status.Signal)
		}
		if m.Status.ExitCode != nil {
			return fmt.Sprintf("the session did not start (exit code %d)", *m.Status.ExitCode)
		}
	}
	return "the session did not start"
}

func hostUpgradeHint(m *Manifest) string {
	if m != nil && m.HostName != "" {
		return brand.Name + " host upgrade " + shellQuote(m.HostName)
	}
	return brand.Name + " host upgrade <host>"
}

func erroredStartError(m *Manifest, logPath string, from int64) *proto.Error {
	msg := startFailedMessage(m, logPath, from)
	if m != nil && m.Status.Source == "digest_mismatch" {
		return UserError("digest_mismatch", msg, hostUpgradeHint(m))
	}
	return UserError("start_failed", msg, "Check the session log with the host doctor.")
}

func startFailedError(err error) *proto.Error {
	var pe *proto.Error
	if errors.As(err, &pe) && pe != nil {
		return pe
	}
	msg := ""
	if err != nil {
		msg = strings.TrimSpace(err.Error())
	}
	if msg == "" {
		msg = "the session did not start"
	}
	if before, after, ok := strings.Cut(msg, ". Try: "); ok && before != "" && after != "" {
		return UserError("start_failed", before, after)
	}
	return UserError("start_failed", msg, "Check the session log with the host doctor.")
}

// attachStartSessionData records the persisted session ID (and address when
// HostName is set) in pe.Data so callers can identify and remove an errored
// session left on the host after a failed start.
func attachStartSessionData(pe *proto.Error, m *Manifest) *proto.Error {
	if pe == nil || m == nil || !validID(m.ID) || len(pe.Data) > 0 {
		return pe
	}
	d := api.StartFailedData{ID: m.ID}
	if h := strings.TrimSpace(m.HostName); h != "" {
		d.Address = h + "/" + m.ID
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return pe
	}
	cp := *pe
	cp.Data = raw
	return &cp
}

func sessionLogPath(m *Manifest) string {
	if m == nil {
		return ""
	}
	if usesSupervisor(m) {
		return paths.SupervisorLog(m.ID)
	}
	return paths.HolderLog(m.ID)
}

func lastErrorLogLine(logPath string, from int64) string {
	b, err := os.ReadFile(logPath)
	if err != nil {
		return ""
	}
	if from > 0 && int64(len(b)) >= from {
		b = b[from:]
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return ""
	}
	lines := strings.Split(trimmed, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], "level=ERROR") {
			return lines[i]
		}
	}
	return ""
}

// BootID identifies the current boot, so a respawn can tell that a reboot happened.
func BootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return string(trimNL(b))
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
