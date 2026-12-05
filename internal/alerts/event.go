// Package alerts sends session events from a host to the user's own
// destinations: a command, an ntfy topic or a webhook (decision 0019).
//
// Each session's holder owns a Dispatcher. It reads the alerts file when the
// file changes, holds needs_input for a short delay, limits how often events
// go out, and delivers them in the background, so a slow destination never
// slows the session. Nothing leaves the host until the user names a
// destination.
package alerts

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Event kinds.
const (
	NeedsInput      = "needs_input"      // the agent waits for the user
	TurnDone        = "turn_done"        // the agent finished a long turn
	Exited          = "exited"           // the program ended with code 0
	Failed          = "failed"           // the program ended with another code or a signal
	OOM             = "oom"              // the memory cap stopped a process
	Memory          = "memory"           // the session is close to its memory cap
	Started         = "started"          // the session started
	Restored        = "restored"         // the session started again after a host restart
	LinkSilent      = "link_silent"      // the guest init stopped sending heartbeats
	ModelBudget     = "model_budget"     // the session reached its model token budget
	DiskFull        = "disk_full"        // the session exceeded disk_max or the host fell below 5% free disk
	WallDowngraded  = "wall_downgraded"  // the session started below its host's wall floor
	EgressBlocked   = "egress_blocked"   // a held request opened, or the model guard / registry gate refused a request
	SecretMinted    = "secret_minted"    // a bound host returned a new credential replaced by a sentinel
	SecretExposed   = "secret_exposed"   // a walled session started with an exposed secret (--expose)
	SecretMisuse    = "secret_misuse"    // a sentinel, foreign credential or decoy value was sent where it should not be
	SandboxReady    = "sandbox_ready"    // a sandbox started and its guest init answered
	SandboxStopped  = "sandbox_stopped"  // a sandbox stopped by stop, idle_stop or max_run
	SandboxError    = "sandbox_error"    // a sandbox failed to start, or its wall failed while running
	HealthDegraded  = "health_degraded"  // a host gained a health problem it did not have
	HealthRecovered = "health_recovered" // a host's last health problem cleared
	SetupDone       = "setup_done"       // a repository setup script finished with code 0
	SetupFailed     = "setup_failed"     // a repository setup script exited with a non-zero code
	Test            = "test"             // sent by the test command only
)

// eventSpec holds the shared metadata for one alert event kind so defaults,
// ntfy tags/priorities and OTLP severities stay in sync from a single table.
type eventSpec struct {
	kind         string
	configurable bool
	defaultOn    bool
	ntfyTag      string
	ntfyPriority string
	otlpSevNum   int
	otlpSevText  string
}

var eventSpecs = []eventSpec{
	{kind: NeedsInput, configurable: true, defaultOn: true, ntfyTag: "bell", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: TurnDone, configurable: true, defaultOn: true, ntfyTag: "white_check_mark", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: Exited, configurable: true, defaultOn: false, ntfyTag: "checkered_flag", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: Failed, configurable: true, defaultOn: true, ntfyTag: "x", ntfyPriority: "high", otlpSevNum: 17, otlpSevText: "ERROR"},
	{kind: OOM, configurable: true, defaultOn: true, ntfyTag: "warning", ntfyPriority: "high", otlpSevNum: 17, otlpSevText: "ERROR"},
	{kind: Memory, configurable: true, defaultOn: true, ntfyTag: "chart_with_upwards_trend", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: Started, configurable: true, defaultOn: false, ntfyTag: "arrow_forward", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: Restored, configurable: true, defaultOn: false, ntfyTag: "arrows_counterclockwise", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: LinkSilent, configurable: true, defaultOn: true, ntfyTag: "warning", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: ModelBudget, configurable: true, defaultOn: true, ntfyTag: "octagonal_sign", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: DiskFull, configurable: true, defaultOn: true, ntfyTag: "floppy_disk", ntfyPriority: "high", otlpSevNum: 17, otlpSevText: "ERROR"},
	{kind: WallDowngraded, configurable: true, defaultOn: true, ntfyTag: "warning", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: EgressBlocked, configurable: true, defaultOn: true, ntfyTag: "no_entry_sign", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: SecretMinted, configurable: true, defaultOn: true, ntfyTag: "key", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: SecretExposed, configurable: true, defaultOn: true, ntfyTag: "warning", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: SecretMisuse, configurable: true, defaultOn: true, ntfyTag: "rotating_light", ntfyPriority: "high", otlpSevNum: 17, otlpSevText: "ERROR"},
	{kind: SandboxReady, configurable: true, defaultOn: true, ntfyTag: "rocket", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: SandboxStopped, configurable: true, defaultOn: true, ntfyTag: "stop_sign", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: SandboxError, configurable: true, defaultOn: true, ntfyTag: "rotating_light", ntfyPriority: "high", otlpSevNum: 17, otlpSevText: "ERROR"},
	{kind: HealthDegraded, configurable: true, defaultOn: true, ntfyTag: "warning", ntfyPriority: "high", otlpSevNum: 13, otlpSevText: "WARN"},
	{kind: HealthRecovered, configurable: true, defaultOn: true, ntfyTag: "white_check_mark", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: SetupDone, configurable: true, defaultOn: true, ntfyTag: "wrench", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
	{kind: SetupFailed, configurable: true, defaultOn: true, ntfyTag: "x", ntfyPriority: "high", otlpSevNum: 17, otlpSevText: "ERROR"},
	{kind: Test, configurable: false, defaultOn: false, ntfyTag: "test_tube", ntfyPriority: "default", otlpSevNum: 9, otlpSevText: "INFO"},
}

func eventSpecFor(kind string) (eventSpec, bool) {
	for _, s := range eventSpecs {
		if s.kind == kind {
			return s, true
		}
	}
	return eventSpec{}, false
}

// Kinds returns a copy of the events a config may name.
func Kinds() []string {
	out := make([]string, 0, len(eventSpecs))
	for _, s := range eventSpecs {
		if s.configurable {
			out = append(out, s.kind)
		}
	}
	return out
}

// DefaultEvents returns a copy of the events sent when a config names none.
func DefaultEvents() []string {
	out := make([]string, 0, len(eventSpecs))
	for _, s := range eventSpecs {
		if s.configurable && s.defaultOn {
			out = append(out, s.kind)
		}
	}
	return out
}

func ntfyTagFor(kind string) string {
	if s, ok := eventSpecFor(kind); ok {
		return s.ntfyTag
	}
	return ""
}

func defaultNtfyPriority(kind string) string {
	if s, ok := eventSpecFor(kind); ok && s.ntfyPriority != "" {
		return s.ntfyPriority
	}
	return "default"
}

func otlpSeverityFor(kind string) (int, string) {
	if s, ok := eventSpecFor(kind); ok && s.otlpSevText != "" {
		return s.otlpSevNum, s.otlpSevText
	}
	return 9, "INFO"
}

// Version is the version of the event's JSON (schema: alert_event). It changes
// only when a field changes meaning or goes away; new fields may appear at any time.
const Version = schema.Version

// Session identifies the session an event is about.
type Session struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Agent string `json:"agent"`
	Dir   string `json:"dir"`
}

// Event is one thing that happened to a session, as destinations get it.
type Event struct {
	V        int     `json:"v"`
	Event    string  `json:"event"`
	Host     string  `json:"host"`
	Session  Session `json:"session"`
	Time     string  `json:"time"` // RFC 3339, UTC
	ExitCode *int    `json:"exit_code,omitempty"`
	Signal   string  `json:"signal,omitempty"`
	// Detail is the agent's question. It is sent only when the config turns
	// it on, because it can hold code.
	Detail string `json:"detail,omitempty"`
	// DetailFrom marks who wrote Detail (such as "guest" for walled sessions,
	// spec 10.8) so command destinations treat untrusted guest text as data.
	DetailFrom string `json:"detail_from,omitempty"`
	// Reason names why a sandbox stopped or failed (such as "max_run",
	// "idle_stop", "stop", or an error cause).
	Reason  string `json:"reason,omitempty"`
	Summary string `json:"summary"`

	// Turn is how long the agent worked, for turn_done. It is not sent.
	Turn time.Duration `json:"-"`
	// Usage is how much of its memory cap the session uses, such as "2.7 of
	// 2.9 GiB", for memory. It goes into the summary.
	Usage string `json:"-"`

	at   time.Time // when the holder raised it
	gen  uint64    // the session's state generation when it was raised
	test bool      // raised by the test command
}

// ends reports whether the event is the session's end: exited, failed, or an
// oom that stopped the program itself. Only an end carries a session-end exit
// code (setup_failed carries the script's exit code and does not end the session).
func (ev Event) ends() bool {
	return ev.ExitCode != nil && (ev.Event == Exited || ev.Event == Failed || ev.Event == OOM)
}

// JSON returns the event as destinations get it.
func (ev Event) JSON() []byte {
	b, _ := json.Marshal(ev)
	return b
}

// Text is the event as a short message: the summary, then the detail if any.
func (ev Event) Text() string {
	if ev.Detail == "" {
		return ev.Summary
	}
	return ev.Summary + "\n\n" + ev.Detail
}

// summary builds the event's one-line human description, such as
// "auth-fix on box needs you".
func summary(ev Event) string {
	name := ev.Session.Name
	if name == "" {
		name = ev.Session.ID
	}
	on := name + " on " + ev.Host
	var s string
	switch ev.Event {
	case NeedsInput:
		s = on + " needs you"
	case TurnDone:
		s = on + " finished a turn"
		if ev.Turn >= time.Second {
			s += " (" + shortDuration(ev.Turn) + ")"
		}
	case Exited:
		s = on + " ended"
	case Failed:
		s = on + " failed (" + exitText(ev) + ")"
	case OOM:
		s = on + " ran out of memory, and a process was stopped"
	case Memory:
		s = on + " is close to its memory cap"
		if ev.Usage != "" {
			s += " (" + ev.Usage + ")"
		}
	case Started:
		s = name + " started on " + ev.Host
	case Restored:
		s = name + " was restored on " + ev.Host + " after a restart"
	case LinkSilent:
		s = on + " stopped answering on its link"
	case ModelBudget:
		s = on + " reached its model token budget"
		if ev.Usage != "" {
			s += " (" + ev.Usage + ")"
		}
	case DiskFull:
		s = on + " ran out of disk space and was stopped"
	case EgressBlocked:
		if ev.Usage != "" {
			s = on + " wants " + ev.Usage
		} else {
			s = on + " had a network request blocked"
			if ev.Reason != "" {
				s += " (" + ev.Reason + ")"
			}
		}
	case SecretMinted:
		s = on + " received a newly minted credential (replaced with a sentinel)"
	case SecretExposed:
		s = on + " started with exposed secrets"
		if ev.Usage != "" {
			s += " (" + ev.Usage + ")"
		}
	case SecretMisuse:
		s = on + " triggered secret misuse"
		if ev.Reason != "" {
			s += " (" + ev.Reason + ")"
		}
	case SandboxReady:
		s = name + " sandbox is ready on " + ev.Host
	case SandboxStopped:
		s = on + " sandbox stopped"
		if ev.Reason != "" {
			s += " (" + ev.Reason + ")"
		}
	case SandboxError:
		s = on + " sandbox hit an error"
		if ev.Reason != "" {
			s += " (" + ev.Reason + ")"
		}
	case HealthDegraded:
		s = ev.Host + " health degraded"
		if ev.Reason != "" {
			s += " (" + ev.Reason + ")"
		}
	case HealthRecovered:
		s = ev.Host + " health recovered"
	case SetupDone:
		s = on + " finished setup"
	case SetupFailed:
		s = on + " setup failed (" + exitText(ev) + ")"
	case WallDowngraded:
		s = on + " started below its wall floor"
		if ev.Usage != "" {
			s += " (" + ev.Usage + ")"
		}
	case Test:
		return "Test alert from " + ev.Host
	default:
		s = on + ": " + ev.Event
	}
	if ev.test {
		s = "Test: " + s
	}
	return s
}

func exitText(ev Event) string {
	switch {
	case ev.Signal != "":
		return "signal: " + ev.Signal
	case ev.ExitCode != nil:
		return "exit " + strconv.Itoa(*ev.ExitCode)
	}
	return "no exit code"
}

// shortDuration formats d as "4m12s" or "1h3m".
func shortDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d >= time.Hour {
		d = d.Round(time.Minute)
	}
	s := d.String()
	s = strings.Replace(s, "m0s", "m", 1)
	return strings.Replace(s, "h0m", "h", 1)
}

// env returns the event as environment variables for a command destination.
// Values go only into the environment and stdin, never into a shell string.
func (ev Event) env() []string {
	vars := [][2]string{
		{"EVENT", ev.Event},
		{"EVENT_VERSION", strconv.Itoa(ev.V)},
		{"HOST", ev.Host},
		{"SESSION_ID", ev.Session.ID},
		{"SESSION_NAME", ev.Session.Name},
		{"SESSION_AGENT", ev.Session.Agent},
		{"SESSION_DIR", ev.Session.Dir},
		{"TIME", ev.Time},
		{"SUMMARY", ev.Summary},
		{"SIGNAL", ev.Signal},
		{"DETAIL", ev.Detail},
	}
	if ev.DetailFrom != "" {
		vars = append(vars, [2]string{"DETAIL_FROM", ev.DetailFrom})
	}
	if ev.Reason != "" {
		vars = append(vars, [2]string{"REASON", ev.Reason})
	}
	if ev.ExitCode != nil {
		vars = append(vars, [2]string{"EXIT_CODE", strconv.Itoa(*ev.ExitCode)})
	}
	out := make([]string, 0, len(vars))
	for _, kv := range vars {
		// The kernel cannot pass a NUL byte in a variable.
		out = append(out, brand.Env(kv[0])+"="+strings.ReplaceAll(kv[1], "\x00", ""))
	}
	return out
}

// knownKind reports whether k is an event a config may name.
func knownKind(k string) bool {
	s, ok := eventSpecFor(k)
	return ok && s.configurable
}

// TestEvent builds the event the test command sends: kind is "test" or any
// event kind, about a made-up session.
func TestEvent(kind, dir string) (Event, error) {
	if kind == "" {
		kind = Test
	}
	if kind != Test && !knownKind(kind) {
		return Event{}, &Error{Msg: fmt.Sprintf("unknown event %q", kind), Hint: "Use one of: test, " + strings.Join(Kinds(), ", ") + "."}
	}
	ev := Event{Event: kind, Session: Session{ID: "test", Name: "alerts-test", Agent: "test", Dir: dir}, test: true}
	switch kind {
	case Failed:
		code := 2
		ev.ExitCode = &code
	case Exited:
		code := 0
		ev.ExitCode = &code
	case TurnDone:
		ev.Turn = 4*time.Minute + 12*time.Second
	case NeedsInput:
		ev.Detail = "Do you want to proceed? (a test question)"
	case Memory:
		ev.Usage = "2.7 of 2.9 GiB"
	case ModelBudget:
		ev.Usage = "2000412 of 2000000 tokens"
	case EgressBlocked:
		ev.Reason = "registry write refused"
	case SandboxStopped:
		ev.Reason = "max_run"
	case SandboxError:
		ev.Reason = "sandbox exited unexpectedly"
	case HealthDegraded:
		ev.Reason = "disk low"
	case WallDowngraded:
		ev.Usage = "none, below process"
	case SecretExposed:
		ev.Usage = "OPENAI_API_KEY"
	case SecretMisuse:
		ev.Reason = "decoy aws, sent to sts.amazonaws.com"
	case SetupDone:
		code := 0
		ev.ExitCode = &code
	case SetupFailed:
		code := 1
		ev.ExitCode = &code
	}
	return ev, nil
}
