package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/diag"
)

// Fixed completion tables and command-tree wiring for internal/cli/completion.go.

var (
	wallItems = []compItem{
		{"auto", "Host's wall floor (default)"},
		{api.LevelNone, "No sandbox wall (needs --downgrade)"},
		{api.LevelProcess, "Bubblewrap process wall"},
		{api.LevelGVisor, "gVisor runsc wall"},
		{api.LevelMicroVM, "Hardware-virtualised microVM wall"},
	}
	floorItems = []compItem{
		{api.LevelNone, "No sandbox wall"},
		{api.LevelProcess, "Bubblewrap process wall"},
		{api.LevelGVisor, "gVisor runsc wall"},
		{api.LevelMicroVM, "Hardware-virtualised microVM wall"},
	}
	hostSetKeys = []compItem{
		{"drain=", "Drain the host (drain=<reason> or drain=off)"},
		{"floor=", "Weakest sandbox level for new sessions"},
		{"idle=", "Idle stop time for a created host"},
		{"label.", "Host label (label.<key>=<value>)"},
		{"trusted=", "Whether you control root on this host"},
	}
	trustedItems = []compItem{
		{"true", "You control root on this host"},
		{"false", "Untrusted host (default)"},
	}
	autostartItems = []compItem{
		{"boot", "Start the VM at boot"},
		{"login", "Start the VM at login"},
		{"off", "Do not start the VM automatically"},
	}
	imagesItems = []compItem{
		{api.ImagesFetchAuto, "Try host download first, fall back to laptop"},
		{api.ImagesFetchHost, "Download runtime files on the host only"},
		{api.ImagesFetchLaptop, "Download on the laptop and upload to the host"},
	}
	rootStepItems = []compItem{
		{"run", "Run the recorded root undo script over sudo"},
		{"print", "Write the root undo script to disk instead of running it"},
		{"skip", "Leave recorded root changes in place"},
	}
	prepareRootStepItems = []compItem{
		{"run", "Run the root setup script over sudo"},
		{"print", "Write the root setup script to disk instead of running it"},
		{"skip", "Skip optional root setup and keep the current level"},
	}
	accountScriptItems = []compItem{
		{"print", "Print the dedicated Linux account, sshd drop-in and undo script without connecting"},
	}
	alertFormatItems = []compItem{
		{"json", "Raw event JSON"},
		{"slack", "Slack incoming webhook"},
		{"discord", "Discord webhook"},
		{"otlp", "OTLP/HTTP log record"},
	}
	doctorFormatItems = []compItem{
		{doctorFormatText, "Plain terminal output (default)"},
		{doctorFormatMarkdown, "Redacted Markdown block for bug reports"},
	}
	alertEventItems = []compItem{
		{"needs_input", "Agent is waiting for input"},
		{"egress_blocked", "Sandbox reached a blocked or unknown host"},
		{"turn_done", "Agent finished a turn"},
		{"exited", "Agent exited"},
		{"failed", "Agent failed"},
		{"oom", "Session hit its memory cap"},
		{"memory", "Session memory warning"},
		{"started", "Session started"},
		{"restored", "Session restored after restart"},
		{"egress_blocked", "Outbound request blocked or held"},
		{"sandbox_ready", "Sandbox started and guest init answered"},
		{"sandbox_stopped", "Sandbox stopped"},
		{"sandbox_error", "Sandbox failed to start or wall failed"},
		{"secret_exposed", "Walled session started with an exposed secret"},
		{"secret_misuse", "Sentinel, foreign credential or decoy used"},
		{"health_degraded", "Host health degraded"},
		{"health_recovered", "Host health recovered"},
	}
	policyDoorItems = []compItem{
		{"net", "Network and egress policy decisions"},
		{"model", "Model API gateway and token budget decisions"},
		{"push", "Git push door decisions"},
		{"pull", "Git pull and copy-out decisions"},
		{"port", "Port forwarding grants and revocations"},
		{"ssh", "Sandbox SSH agent and tunnel decisions"},
		{"exec", "Command execution and child session decisions"},
		{"sftp", "File copy-in and SFTP decisions"},
		{"secret", "Bound and exposed secret events"},
		{"wall", "Sandbox start, stop and wall lifecycle events"},
	}
	presetItems = []compItem{
		{"locked", "Only the agent's model API and login hosts"},
		{"balanced", "Agent hosts plus package registries and code hosts"},
		{"open", "Full network (public hosts and LAN, excluding host and metadata)"},
	}
	profileItems = []compItem{
		{diag.ProfileCPU, "CPU profile"},
		{diag.ProfileHeap, "Heap memory profile"},
		{diag.ProfileGoroutine, "Goroutine stack profile"},
	}
	editorItems = []compItem{
		{client.EditorCode, "Visual Studio Code"},
		{client.EditorCursor, "Cursor"},
		{client.EditorZed, "Zed"},
	}
	waitStateItems = []compItem{
		{client.WaitIdle, "Agent is idle and ready for input"},
		{client.WaitNeedsInput, "Agent is waiting for user approval or input"},
		{client.WaitEnded, "Agent exited, errored, stopped or was lost"},
		{client.WaitRunning, "Session started and is running"},
	}
	machineProviderItems = []compItem{
		{"e2b", "Make an E2B sandbox for this session"},
	}
)

type argCompletionBinding struct {
	path []string
	fn   cobra.CompletionFunc
}

type flagCompletionBinding struct {
	path []string
	flag string
	fn   cobra.CompletionFunc
}

// wireCompletions attaches argument and flag value completion functions across
// the command tree.
func wireCompletions(root *cobra.Command) {
	root.ValidArgsFunction = completeRootPlugins
	for _, b := range argCompletionBindings() {
		if c := findPath(root, b.path...); c != nil {
			c.ValidArgsFunction = b.fn
		}
	}
	for _, b := range flagCompletionBindings() {
		if c := findPath(root, b.path...); c != nil {
			_ = c.RegisterFlagCompletionFunc(b.flag, b.fn)
		}
	}
}

// verifyCompletionBindings checks that every argument and flag binding resolves
// on root and has a completion function registered, catching renames in tests.
func verifyCompletionBindings(root *cobra.Command) []string {
	var missing []string
	for _, b := range argCompletionBindings() {
		c := findPath(root, b.path...)
		if c == nil || c.ValidArgsFunction == nil {
			missing = append(missing, "command "+strings.Join(b.path, " "))
		}
	}
	for _, b := range flagCompletionBindings() {
		c := findPath(root, b.path...)
		if c == nil {
			missing = append(missing, "command "+strings.Join(b.path, " "))
			continue
		}
		if _, ok := c.GetFlagCompletionFunc(b.flag); !ok {
			missing = append(missing, "flag "+strings.Join(b.path, " ")+" --"+b.flag)
		}
	}
	return missing
}

func argCompletionBindings() []argCompletionBinding {
	var out []argCompletionBinding
	add := func(fn cobra.CompletionFunc, paths ...[]string) {
		for _, p := range paths {
			out = append(out, argCompletionBinding{path: p, fn: fn})
		}
	}

	add(completeSchemas, []string{"api", "schema"})

	add(completeHostAt(0),
		[]string{"ls"},
		[]string{"prune"},
		[]string{"host", "prepare"},
		[]string{"host", "show"},
		[]string{"host", "upgrade"},
		[]string{"host", "rm"},
		[]string{"host", "rekey"},
		[]string{"host", "test"},
		[]string{"host", "doctor"},
		[]string{"host", "restore"},
		[]string{"host", "alerts"},
		[]string{"host", "alerts", "set"},
		[]string{"host", "alerts", "test"},
		[]string{"host", "alerts", "log"},
		[]string{"host", "alerts", "off"},
		[]string{"host", "start"},
		[]string{"host", "stop"},
		[]string{"host", "status"},
		[]string{"image", "ls"},
	)

	add(completeNewHostArg, []string{"new"})
	add(completeHostDefaultArg, []string{"host", "default"})

	add(completeSessionAt(0),
		[]string{"attach"},
		[]string{"shell"},
		[]string{"open"},
		[]string{"exec"},
		[]string{"fork"},
		[]string{"rewind"},
		[]string{"show"},
		[]string{"rm"},
		[]string{"resume"},
		[]string{"stop"},
		[]string{"rename"},
		[]string{"send"},
		[]string{"wait"},
		[]string{"ports"},
		[]string{"forward"},
		[]string{"pull"},
		[]string{"logs"},
		[]string{"policy", "learn"},
		[]string{"debug", "start"},
		[]string{"debug", "stop"},
		[]string{"debug", "save"},
		[]string{"image", "save"},
	)

	add(cobra.NoFileCompletions,
		[]string{"setup"},
		[]string{"host"},
		[]string{"host", "add"},
		[]string{"host", "ls"},
		[]string{"agents"},
		[]string{"agents", "ls"},
		[]string{"image"},
		[]string{"policy"},
		[]string{"policy", "ls"},
		[]string{"policy", "allow"},
		[]string{"policy", "deny"},
		[]string{"policy", "rm"},
		[]string{"policy", "check"},
		[]string{"policy", "refuse"},
		[]string{"policy", "log"},
		[]string{"secret"},
		[]string{"policy", "apply"},
		[]string{"policy", "lockdown"},
		[]string{"policy", "edit"},
		[]string{"doctor"},
		[]string{"doctor", "terminal"},
		[]string{"doctor", "keys"},
		[]string{"debug"},
		[]string{"config"},
		[]string{"config", "check"},
		[]string{"config", "keymap"},
		[]string{"config", "path"},
		[]string{"api"},
		[]string{"mcp"},
		[]string{"ssh-config"},
		[]string{"demo"},
		[]string{"upgrade"},
		[]string{"version"},
	)

	out = append(out,
		argCompletionBinding{path: []string{"host", "set"}, fn: completeHostSet},
		argCompletionBinding{path: []string{"host", "create"}, fn: completeCreateArgs},
		argCompletionBinding{path: []string{"agents", "install"}, fn: completeAgentAndHost(completeInstallableAgents)},
		argCompletionBinding{path: []string{"agents", "login"}, fn: completeAgentAndHost(completeLoginAgents)},
		argCompletionBinding{path: []string{"image", "pull"}, fn: completeImagePullArgs},
		argCompletionBinding{path: []string{"image", "rm"}, fn: completeHostAt(1)},
		argCompletionBinding{path: []string{"debug", "profile"}, fn: completeDebugProfileArgs},
		argCompletionBinding{path: []string{"debug", "bundle"}, fn: completeDebugBundleArgs},
		argCompletionBinding{path: []string{"cp"}, fn: completeCPArgs},
		argCompletionBinding{path: []string{"events"}, fn: completeEventsArg},
	)
	out = append(out, argCompletionBinding{path: []string{"run"}, fn: completeRunArgs})
	out = append(out, argCompletionBinding{path: []string{"secret", "set"}, fn: completeSecretAt(0)})
	return out
}

func flagCompletionBindings() []flagCompletionBinding {
	base := []flagCompletionBinding{
		{path: []string{"ls"}, flag: "host", fn: completeHosts},
		{path: []string{"agents", "install"}, flag: "host", fn: completeHosts},
		{path: []string{"agents", "login"}, flag: "host", fn: completeHosts},
		{path: []string{"setup"}, flag: "host", fn: completeHosts},
		{path: []string{"host", "set"}, flag: "confirm", fn: completeConfirmHost},
		{path: []string{"host", "rm"}, flag: "confirm", fn: completeConfirmHost},
		{path: []string{"host", "rm"}, flag: "root-step", fn: completeFixed(rootStepItems)},
		{path: []string{"host", "rekey"}, flag: "confirm", fn: completeConfirmHost},
		{path: []string{"new"}, flag: "agent", fn: completeAgents},
		{path: []string{"new"}, flag: "in", fn: completeSessions},
		{path: []string{"new"}, flag: "wall", fn: completeFixed(wallItems)},
		{path: []string{"new"}, flag: "preset", fn: completeFixed(presetItems)},
		{path: []string{"new"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "ls"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "ls"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "ls"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "ls"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "allow"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "allow"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "allow"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "allow"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "deny"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "deny"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "deny"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "deny"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "rm"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "rm"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "rm"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "rm"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "check"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "check"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "check"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "check"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "check"}, flag: "agent", fn: completeAgents},
		{path: []string{"policy", "refuse"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "log"}, flag: "in", fn: completeSessions},
		{path: []string{"policy", "log"}, flag: "door", fn: completeFixed(policyDoorItems)},
		{path: []string{"policy", "lockdown"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "learn"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "learn"}, flag: "profile", fn: completeProfiles},
		{path: []string{"policy", "edit"}, flag: "host", fn: completeHosts},
		{path: []string{"policy", "edit"}, flag: "repo", fn: completeRepos},
		{path: []string{"policy", "edit"}, flag: "profile", fn: completeProfiles},
		{path: []string{"new"}, flag: "secret", fn: completeSecrets},
		{path: []string{"new"}, flag: "expose", fn: completeSecrets},
		{path: []string{"new"}, flag: "ssh-key", fn: completeSSHKeys},
		{path: []string{"new"}, flag: "need", fn: completeNeedFlag},
		{path: []string{"new"}, flag: "machine", fn: completeFixed(machineProviderItems)},
		{path: []string{"resume"}, flag: "secret", fn: completeSecrets},
		{path: []string{"fork"}, flag: "secret", fn: completeSecrets},
		{path: []string{"rewind"}, flag: "secret", fn: completeSecrets},
		{path: []string{"setup"}, flag: "create", fn: completeProviders},
		{path: []string{"setup"}, flag: "agents", fn: completeAgentsList},
		{path: []string{"host", "add"}, flag: "floor", fn: completeFixed(floorItems)},
		{path: []string{"host", "add"}, flag: "autostart", fn: completeFixed(autostartItems)},
		{path: []string{"host", "add"}, flag: "images", fn: completeFixed(imagesItems)},
		{path: []string{"host", "add"}, flag: "root-step", fn: completeFixed(prepareRootStepItems)},
		{path: []string{"host", "add"}, flag: "account-script", fn: completeFixed(accountScriptItems)},
		{path: []string{"host", "prepare"}, flag: "floor", fn: completeFixed(floorItems)},
		{path: []string{"host", "prepare"}, flag: "images", fn: completeFixed(imagesItems)},
		{path: []string{"host", "prepare"}, flag: "root-step", fn: completeFixed(prepareRootStepItems)},
		{path: []string{"host", "upgrade"}, flag: "images", fn: completeFixed(imagesItems)},
		{path: []string{"host", "create"}, flag: "floor", fn: completeFixed(floorItems)},
		{path: []string{"host", "create"}, flag: "autostart", fn: completeFixed(autostartItems)},
		{path: []string{"host", "alerts", "set"}, flag: "format", fn: completeFixed(alertFormatItems)},
		{path: []string{"host", "alerts", "set"}, flag: "events", fn: completeAlertEvents},
		{path: []string{"host", "alerts", "test"}, flag: "event", fn: completeAlertTestEvent},
		{path: []string{"doctor"}, flag: "format", fn: completeFixed(doctorFormatItems)},
		{path: []string{"doctor"}, flag: "host", fn: completeHosts},
		{path: []string{"host", "doctor"}, flag: "format", fn: completeFixed(doctorFormatItems)},
		{path: []string{"run"}, flag: "host", fn: completeHostsWithAuto},
		{path: []string{"run"}, flag: "wall", fn: completeFixed(wallItems)},
		{path: []string{"open"}, flag: "editor", fn: completeFixed(editorItems)},
		{path: []string{"wait"}, flag: "until", fn: completeFixed(waitStateItems)},
		{path: []string{"send"}, flag: "wait", fn: completeFixed(waitStateItems)},
	}
	return base
}

func completeNewHostArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeHostsWithAuto(cmd, args, toComplete)
}

func completeHostDefaultArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeHostsWithAuto(cmd, args, toComplete)
}

func completeHostsWithAuto(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	saved, err := storeOf(cmd).LoadHosts()
	if err != nil || len(saved) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	hosts, dir := completeHosts(cmd, args, toComplete)
	auto := matchItems([]compItem{{val: client.HostAuto, desc: "Pick the best host from live room"}}, toComplete)
	return append(auto, hosts...), dir
}

func completeNeedFlag(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	prefix := toComplete[:strings.LastIndex(toComplete, ",")+1]
	seen := map[string]bool{}
	for _, part := range strings.Split(prefix, ",") {
		if p := strings.TrimSpace(part); p != "" {
			seen[p] = true
		}
	}
	items := []compItem{
		{val: "arch=amd64", desc: "Require an amd64 host"},
		{val: "arch=arm64", desc: "Require an arm64 host"},
		{val: "tier=shared", desc: "Include shared hosts in the pool"},
	}
	if hosts, err := storeOf(cmd).LoadHosts(); err == nil {
		featSeen := map[string]bool{}
		for _, h := range hosts {
			if h.Place == nil {
				continue
			}
			for _, f := range h.Place.Features {
				if clean := cleanCompToken(f); clean != "" && !featSeen[clean] {
					featSeen[clean] = true
					items = append(items, compItem{val: clean, desc: "Host placement feature"})
				}
			}
		}
	}
	return completeCommaItems(items, prefix, seen, toComplete), cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
}

// findPath walks subcommands by exact name without executing aliases or errors.
func findPath(root *cobra.Command, names ...string) *cobra.Command {
	cur := root
	for _, name := range names {
		var next *cobra.Command
		for _, sub := range cur.Commands() {
			if sub.Name() == name {
				next = sub
				break
			}
		}
		if next == nil {
			return nil
		}
		cur = next
	}
	return cur
}
