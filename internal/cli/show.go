package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/render"
	"github.com/iamlakshya/simstim/internal/screen"
)

// show describes one session (docs/contributing/cli-spec.md 9.6).

func showCmd() *cobra.Command {
	var asJSON, screen bool
	cmd := &cobra.Command{
		Use:   "show [<host>/<session>|-]",
		Short: "Describe a session",
		Long: "Prints everything about one session, one line for each detail that it has. With --screen,\n" +
			"prints the session's last screen as plain text (or adds a screen field with --json). Without\n" +
			"a session, and at a terminal, it lets you pick one from a list. It does not wake a stopped host.",
		Example: "  " + brand.Name + " show my-vps/auth-fix\n" +
			"  " + brand.Name + " show my-vps/auth-fix --screen\n" +
			"  " + brand.Name + " show auth-fix --json   # the host is found when the name is unique\n" +
			"  " + brand.Name + " show -                 # the last session you attached to",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := sessionArg(cmd, args, false)
			if err != nil {
				return err
			}
			// Describing a session is no reason to start a machine.
			err = a.open(client.WithoutWake(cmd.Context()), cmd, func(ctx context.Context, f found) error {
				if screen {
					return showScreen(cmd, ctx, f, asJSON)
				}
				snap, policyErr := fetchShowPolicySnapshot(ctx, f)
				if policyErr != nil {
					note(cmd, "policy_read_failed", "Warning: could not read session policy: "+describe(policyErr, cmd).msg)
				}
				st := appFromContext(ctx).engine.Store()
				changedLayers, driftErr := showChangedPolicyLayers(st, f.host, *f.s, snap)
				if driftErr != nil {
					note(cmd, "policy_drift_failed", "Warning: could not check local policy drift: "+describe(driftErr, cmd).msg)
				}
				if asJSON {
					obj := sessionObject(f.host.Name, *f.s)
					if snap != nil {
						mapped := mapPolicySnapshot(*snap)
						obj.Policy = &mapped
					}
					return printJSONCmd(cmd, obj)
				}
				imageOrigin := ""
				if f.s.Wall != nil && f.s.Wall.Image != "" {
					imageOrigin = loadSavedImageIndexNote(cmd, st).Origin(f.s.Wall.Image, f.s.Wall.ImageDigest)
				}
				return outPrintf(cmd, "%s", describeSessionFull(f.host.Name, *f.s, snap, changedLayers, imageOrigin))
			})
			return stoppedHost(cmd.Context(), a.host, err)
		},
	}
	addJSON(cmd, &asJSON)
	cmd.Flags().BoolVar(&screen, "screen", false, "print the session's last screen as plain text (with --json, adds screen)")
	return cmd
}

func fetchShowPolicySnapshot(ctx context.Context, f found) (*api.PolicySnapshot, error) {
	if !api.IsWalled(f.s.Wall) || client.Ended(*f.s) || !f.conn.HasFeature(api.FeaturePolicy) {
		return nil, nil
	}
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	got, err := f.conn.PolicyList(pctx, f.s.ID)
	if err != nil {
		return nil, err
	}
	return &got, nil
}

func showChangedPolicyLayers(st *client.Store, host client.Host, s client.Session, snap *api.PolicySnapshot) ([]string, error) {
	if snap == nil || !client.IsRunningWalledPrimary(s) {
		return nil, nil
	}
	if st == nil {
		st = client.DefaultStore()
	}
	rawSettings, err := st.LoadSettingsRawStrict()
	if err != nil {
		return nil, err
	}
	if !client.SessionPolicyDrifted(rawSettings, &host, s) {
		return nil, nil
	}
	localLayers, _, _, err := client.SessionConfigLayers(rawSettings, &host, s)
	if err != nil {
		return nil, err
	}
	return client.DiffSessionLayers(host.Name, s, localLayers, snap.Layers).ChangedLayers, nil
}

// showScreen reads the session's last screen through the peek op and prints it
// as plain text, or adds it to the session's JSON object (cli-spec 9.6).
func showScreen(cmd *cobra.Command, ctx context.Context, f found, asJSON bool) error {
	if !f.conn.HasFeature("peek") {
		return &client.UserError{
			Msg:  "the helper on " + f.host.Name + " is too old to read a session's screen",
			Hint: brand.Name + " host upgrade " + client.ShellQuote(f.host.Name),
			Code: "helper_old",
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, cols, rows, err := f.conn.Peek(pctx, f.s.ID, screen.PeekBytes)
	if err != nil {
		return err
	}
	lines := screen.RenderPlain(data, cols, rows)
	if asJSON {
		obj := sessionObject(f.host.Name, *f.s)
		obj.Screen = lines
		return printJSONCmd(cmd, obj)
	}
	for _, line := range lines {
		if err := outPrintf(cmd, "%s\n", line); err != nil {
			return err
		}
	}
	return nil
}

// detail is one line of show: a label, and the value.
type detail struct{ label, value string }

// describeSession is the text of show: a title line, then one line for
// each field of the session that has a value, in the order of the type,
// then the command that attaches, which names the session by host/ID.
// Every value from the host is cleaned of control and hidden characters.
// The name is in the title. The state line says where the state came from
// and why the agent ended, so a field that it says faithfully has no line
// of its own. The size joins the columns and the rows.
func describeSession(host string, s client.Session) string {
	return describeSessionWithPolicy(host, s, nil)
}

func describeSessionWithPolicy(host string, s client.Session, snap *api.PolicySnapshot) string {
	return describeSessionFull(host, s, snap, nil, "")
}

func describeSessionFull(host string, s client.Session, snap *api.PolicySnapshot, changedLayers []string, imageOrigin string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s on %s\n", shown(nameOf(s)), shown(host))
	for _, d := range sessionDetails(s, imageOrigin) {
		fmt.Fprintf(&b, "  %-15s %s\n", d.label, shown(d.value))
	}
	if snap != nil {
		for _, d := range policySnapshotDetails(*snap) {
			fmt.Fprintf(&b, "  %-15s %s\n", d.label, shown(d.value))
		}
	}
	if len(changedLayers) > 0 {
		fmt.Fprintf(&b, "  %-15s %s\n", "Policy changed", shown(strings.Join(changedLayers, ", ")+" (run "+brand.Name+" policy apply)"))
	}
	fmt.Fprintf(&b, "  %-15s %s\n", "Attach", sessionCommand(host, s.ID, "attach"))
	return b.String()
}

// sessionDetails is the lines of show for s, without its title and its
// attach line.
func sessionDetails(s client.Session, imageOrigin string) []detail {
	var ds []detail
	add := func(label, value string) {
		if value != "" {
			ds = append(ds, detail{label, value})
		}
	}
	state := showState(s)
	add("ID", s.ID)
	add("Agent", s.Agent)
	add("Folder", s.Cwd)
	add("State", state)
	add("Since", showTime(s.Since))
	add("Reason", unsaid(state, s.Reason))
	if s.ExitCode != nil && unsaid(state, fmt.Sprintf("exit code %d", *s.ExitCode)) != "" {
		add("Exit code", strconv.Itoa(*s.ExitCode))
	}
	add("Signal", unsaid(state, s.Signal))
	if s.OOM && !strings.Contains(state, "out of memory") && !strings.Contains(state, "hit the cap") {
		add("Memory cap hit", "yes")
	}
	add("Created", showTime(s.CreatedAt))
	add("Last activity", showTime(s.LastActivityAt))
	add("Last attached", showTime(s.LastAttachedAt))
	if client.Ended(s) && s.Alive {
		add("Session", "still open: resume starts the agent again, and rm removes it")
	}
	add("Unit", s.Unit)
	add(memoryDetail(s))
	if !client.Ended(s) && s.CPUPercent != nil {
		add("CPU", render.FormatCPUPercent(s.CPUPercent))
	}
	add("Host helper", s.HostVersion)
	if advs := client.SessionAdvisories(s); len(advs) > 0 {
		add("Advisory", "exposed ("+client.AdvisoryIDs(advs)+"): end the session when it is idle and start a new one")
	}
	if client.SessionRuntimeOutdated(s) {
		add("Runtime", "outdated: end the session when it is idle and start a new one")
	}
	if s.Cols > 0 && s.Rows > 0 {
		add("Size", fmt.Sprintf("%d×%d", s.Cols, s.Rows))
	}
	if s.FullScreen {
		add("Full screen", "yes")
	}
	add("Missing secrets", strings.Join(s.MissingSecrets, ", "))
	add("Secrets", strings.Join(s.Secrets, ", "))
	add("Bound secrets", strings.Join(s.BoundSecrets, ", "))
	if len(s.ExposedSecrets) > 0 {
		add("Exposed secrets", "exposed: "+strings.Join(s.ExposedSecrets, ", "))
	}
	if len(s.SSHKeys) > 0 {
		add("SSH keys", "ssh-key: "+strings.Join(s.SSHKeys, ", "))
	}
	if len(s.LeftOnLaptop) > 0 {
		add("Left on this laptop", strings.Join(s.LeftOnLaptop, ", "))
	}
	add("Decoy", decoyDetailValue(s))
	addSandboxDetails(add, s, imageOrigin)
	add("Usage", showUsage(s.Usage))
	add("Models", showUsageModels(s.Usage))
	if s.DebugUntil != nil {
		add("Debug until", showTime(*s.DebugUntil))
	}
	return ds
}

func addSandboxDetails(add func(string, string), s client.Session, imageOrigin string) {
	add("Sandbox", showSandbox(s.Wall, imageOrigin))
	if s.SandboxOf != "" {
		add("Sandbox of", s.SandboxOf)
	}
	if s.ForkOf != "" {
		parent := s.ForkOfName
		if parent == "" {
			parent = s.ForkOf
		}
		add("Forked from", parent)
	}
	if s.Wall != nil && s.Wall.ImageDigest != "" {
		add("Image digest", s.Wall.ImageDigest)
	}
	if s.State == api.StateStopped && s.Wall != nil && s.Wall.MemoryKept {
		add("Memory snapshot", "kept (attach or resume restores running processes)")
	}
	add("Checkpoints", showCheckpoints(s.Wall))
	if api.IsWalled(s.Wall) {
		add("Policy", showSessionPolicy(s))
		if len(s.Held) > 0 {
			add("Held requests", strings.Join(s.Held, ", "))
		}
	}
	if s.SSHConnections > 0 {
		add("SSH", fmt.Sprintf("%d open", s.SSHConnections))
	}
}

// memoryDetail is the memory line of show: the use against the cap while the
// session runs, else the cap alone, or nothing.
func memoryDetail(s client.Session) (label, value string) {
	switch {
	case !client.Ended(s) && s.MemoryCurrent > 0:
		return "Memory", render.FormatMemoryUsage(s.MemoryCurrent, s.MemoryMax)
	case s.MemoryMax > 0:
		return "Memory cap", showSize(s.MemoryMax)
	}
	return "", ""
}

// showCheckpoints is the checkpoints line of a microvm session, or "" for
// any other sandbox.
func showCheckpoints(w *api.WallInfo) string {
	if w == nil || w.Level != api.LevelMicroVM {
		return ""
	}
	switch {
	case w.CheckpointsOff != "":
		return "off, " + w.CheckpointsOff
	case w.CheckpointsPaused != "":
		return "paused: " + w.CheckpointsPaused
	case w.Checkpoints > 0:
		return fmt.Sprintf("on (keep %d)", w.Checkpoints)
	}
	return ""
}

// saidAs maps a reason that the host sends as a code to the words of the
// state line that say it.
var saidAs = map[string]string{"oom": "out of memory", api.ReasonChildOOM: "hit the cap"}

// unsaid is value, unless the state line already says it: then "".
func unsaid(state, value string) string {
	value = shown(value)
	words := value
	if w, ok := saidAs[value]; ok {
		words = w
	}
	if value == "" || strings.Contains(state, words) {
		return ""
	}
	return value
}

// decoyDetailValue formats whether a decoy credential was triggered in s.
func decoyDetailValue(s client.Session) string {
	if !s.DecoyUsed {
		return ""
	}
	if s.DecoyDetail != "" {
		return "decoy used (" + s.DecoyDetail + ")"
	}
	return "decoy used"
}

// showState is the session's state as ls prints it, with where the state
// came from: "working (from hooks)", "errored (exit code 3, from process)".
func showState(s client.Session) string {
	if s.State == "" {
		return ""
	}
	var why []string
	if c := endCause(s); c != "" {
		why = append(why, c)
	}
	if s.Source != "" {
		why = append(why, "from "+shown(s.Source))
	}
	st := strings.ReplaceAll(shown(s.State), "_", " ")
	if len(why) == 0 {
		return st
	}
	return st + " (" + strings.Join(why, ", ") + ")"
}

// showZone is the time zone of show's times: the local one. Tests set it.
var showZone = time.Local

// showTime is t in the local time, such as "10 Nov 2026 10:40", or "" for
// a zero time.
func showTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(showZone).Format("2 Jan 2006 15:04")
}

// showSize is a size in bytes as a person reads it, such as "4.0 GiB",
// or "" for none.
func showSize(n int64) string {
	switch {
	case n <= 0:
		return ""
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	}
	return client.FormatByteSize(n)
}

func showSessionPolicy(s client.Session) string {
	var parts []string
	if s.Lockdown {
		parts = append(parts, "lockdown")
	}
	if s.Wall != nil && s.Wall.Preset != "" {
		parts = append(parts, "preset "+s.Wall.Preset)
	}
	if s.Unknown != "" {
		parts = append(parts, "unknown "+s.Unknown)
	}
	if s.Profile != "" {
		parts = append(parts, "profile "+s.Profile)
	}
	if s.Repo != "" {
		parts = append(parts, "repo "+s.Repo)
	}
	return strings.Join(parts, ", ")
}

func policySnapshotDetails(snap api.PolicySnapshot) []detail {
	var ds []detail
	layerSet := map[string]bool{}
	var layers []string
	allowCount, denyCount := 0, 0
	for _, r := range snap.Rules {
		if r.Layer != "" && !layerSet[r.Layer] {
			layerSet[r.Layer] = true
			layers = append(layers, r.Layer)
		}
		if r.Action == "deny" {
			denyCount++
		} else {
			allowCount++
		}
	}
	if len(layers) > 0 {
		ds = append(ds, detail{"Policy layers", strings.Join(layers, ", ")})
	}
	if len(snap.Rules) > 0 || len(snap.Held) > 0 {
		counts := fmt.Sprintf("%d allow, %d deny", allowCount, denyCount)
		if len(snap.Held) > 0 {
			counts += fmt.Sprintf(", %d held", len(snap.Held))
		}
		ds = append(ds, detail{"Policy rules", counts})
	}
	return ds
}

func showSandbox(w *api.WallInfo, imageOrigin string) string {
	if w == nil || w.Level == "" {
		return ""
	}
	var opts []string
	if w.DowngradedFrom != "" {
		if w.DowngradedFrom == "default" || w.DowngradedFrom == api.LevelNone {
			opts = append(opts, "! downgraded")
		} else {
			opts = append(opts, "! below the floor "+w.DowngradedFrom)
		}
	}
	if w.NextLevel != "" && w.NextLevel != w.Level {
		opts = append(opts, w.NextLevel+" at the next start")
	}
	if w.OwnAccount {
		opts = append(opts, "own account")
	}
	if w.Sudo {
		opts = append(opts, "root")
	}
	if w.Docker {
		opts = append(opts, "docker")
	}
	if w.System == api.SandboxSystemKeep {
		opts = append(opts, "keep-system")
	}
	if w.Image != "" {
		imgText := "image " + w.Image
		if imageOrigin != "" {
			imgText += " (made on " + imageOrigin + ")"
		}
		opts = append(opts, imgText)
	}
	if len(opts) == 0 {
		return w.Level
	}
	return fmt.Sprintf("%s (%s)", w.Level, strings.Join(opts, ", "))
}

// stoppedHost is the error of show on a host that did not answer, for a
// host that its provider script starts, when the script's status says that
// the host is stopped: show does not start a stopped host, so the hint
// says what does. Any other error, such as a key that SSH refused, or a
// status that does not say stopped, stays as it is, with its own hint.
func stoppedHost(ctx context.Context, h client.Host, err error) error {
	var ue *client.UserError
	if h.Provider == nil || !errors.As(err, &ue) || ue.Code != "unreachable" {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, serr := client.RunProvider(sctx, h, "status")
	var st client.ProviderStatus
	if serr != nil || json.Unmarshal(out, &st) != nil || st.State != "stopped" {
		return err
	}
	hint := hostStartHint(h.Name)
	if h.Provider.WakeOnAttach {
		hint += " (an attach to one of its sessions starts it too)"
	}
	return &client.UserError{Msg: h.Name + " is stopped, and show does not start it", Hint: hint, Code: "host_stopped"}
}
