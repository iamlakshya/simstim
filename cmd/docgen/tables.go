package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/cli"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keymap"
)

// keymapPage lists the launcher's commands and their default keys, from the
// command registry.
func keymapPage() []byte {
	var b strings.Builder
	b.WriteString(header("Keys", "3"))
	fmt.Fprintf(&b, "The launcher's commands and their default keys. Every command is also in the command palette (`ctrl+o`). To change a key, add the command's name under `[keymap]` in `config.toml`; `%s config keymap` prints the keys in effect.\n\n", brand.Name)
	b.WriteString("```toml\n[keymap]\n\"session: delete\" = \"x\"          # one key\n\"session: rename\" = [\"r\", \"f2\"]  # several\n\"host: details\" = \"\"             # palette only\n```\n\n")
	b.WriteString("| Command | Keys |\n| --- | --- |\n")
	for _, e := range keymap.Resolve(nil) {
		keys := "palette only"
		if len(e.Keys) > 0 {
			ks := make([]string, len(e.Keys))
			for i, k := range e.Keys {
				ks[i] = "`" + strings.ReplaceAll(k, "|", "\\|") + "`"
			}
			keys = strings.Join(ks, ", ")
		}
		fmt.Fprintf(&b, "| %s | %s |\n", e.Command, keys)
	}
	d := client.DefaultSettings()
	fmt.Fprintf(&b, "\nWhile you are attached to a session, only two keys are the client's: `%s` detaches, and `%s` pastes an image from the clipboard. Both are settings in [the configuration](config.md); everything else goes to the agent unchanged.\n", d.Attach.DetachKey, d.Attach.ImagePasteKey)
	return []byte(b.String())
}

// agentsPage lists the agent table.
func agentsPage() ([]byte, error) {
	rules, err := agents.LoadRules()
	if err != nil {
		return nil, fmt.Errorf("load agent rules: %w", err)
	}
	var b strings.Builder
	b.WriteString(header("Agents", "4"))
	fmt.Fprintf(&b, "Any terminal program runs in a session (`%s new <host> -- <command>`). The agents below are rows in the agent table (`internal/agents`), so %s knows how to start and resume them, tell when they need you, wire their model gateway routes and bound secrets, set default egress hosts and sandbox state folders, and flag agent project files during `pull`.\n\n", brand.Name, brand.DisplayName)
	b.WriteString("| Support | Meaning |\n| --- | --- |\n")
	b.WriteString("| first-class | Tested end to end on every release; status from the agent's own hooks; resumes after a reboot; wired for the model gateway |\n")
	b.WriteString("| supported | Tested when the test host has it |\n")
	b.WriteString("| best-effort | In the table; contributors keep it working |\n\n")
	b.WriteString("| Agent | `--agent` | Support | Program | Starts with | Resumes with | Forks with | Status from | Inline mode |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, a := range agents.All() {
		var from []string
		if len(a.Hooks) > 0 {
			from = append(from, "hooks")
		}
		if len(rules[a.Kind]) > 0 {
			from = append(from, "screen rules")
		}
		status := "output"
		if len(from) > 0 {
			status = strings.Join(from, ", ")
		}
		resume := "—"
		if len(a.Resume) > 0 {
			resume = "`" + strings.Join(a.Resume, " ") + "`"
		} else if len(a.Continue) > 0 {
			resume = "`" + strings.Join(a.Continue, " ") + "`"
		}
		forkCmd := "—"
		if len(a.Fork) > 0 {
			forkCmd = "`" + strings.Join(a.Fork, " ") + "`"
		} else if len(a.Continue) > 0 {
			forkCmd = "`" + strings.Join(a.Continue, " ") + "`"
		}
		inline := "—"
		if a.Inline.Has() {
			parts := make([]string, 0, len(a.Inline.Env)+len(a.Inline.Args))
			for _, k := range sortedKeys(a.Inline.Env) {
				parts = append(parts, k+"="+a.Inline.Env[k])
			}
			parts = append(parts, a.Inline.Args...)
			inline = "`" + strings.Join(parts, " ") + "`"
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | `%s` | `%s` | %s | %s | %s | %s |\n", a.Title, a.Kind, a.Support, strings.Join(a.Binaries, "`, `"), strings.Join(a.Launch, " "), resume, forkCmd, status, inline)
	}
	b.WriteString("\n**Inline mode** is how an agent draws in the terminal's normal screen, so your terminal keeps its scrollback. `new --inline`, or `agents.inline` in [the configuration](config.md), starts agents that have one this way; see [keep your scrollback](../how-to/scrollback.md).\n")
	approvalsTable(&b)
	pinnedReleasesTable(&b)
	installTable(&b)
	b.WriteString("\nTo add an agent, add a row to the table and, if it has them, screen rules in `internal/agents/rules/`. See [the contributing guide](../../CONTRIBUTING.md).\n")
	return []byte(b.String()), nil
}

// pinnedReleasesTable lists the verified upstream releases pinned in
// internal/agents/releases.toml for walled sessions (decision 0061).
func pinnedReleasesTable(b *strings.Builder) {
	b.WriteString("\n## Pinned releases for walled sessions\n\n")
	b.WriteString("Walled sessions (`process`, `gvisor` and `microvm`) never run agent binaries from `~/.local` or the host `PATH`. Instead, the host downloads each pinned release from `internal/agents/releases.toml`, checks its exact byte size and SHA-256 (plus SRI `sha512` integrity for npm tarballs) into `~/.local/share/" + brand.Name + "/artefacts/sha256/`, and mounts it read-only under `/opt/agents/`. `scripts/pins-watch.py` checks these pins daily.\n\n")
	b.WriteString("| Agent | Version | Format | Platforms |\n| --- | --- | --- | --- |\n")
	for _, a := range agents.All() {
		if a.Release == nil {
			continue
		}
		plats := a.Release.SupportedPlatforms()
		fmt.Fprintf(b, "| %s | `%s` | `%s` | %s |\n", a.Title, a.Release.Version, a.Release.Format, codeList(plats))
	}
}

// approvalsTable lists the form of each agent's session IDs, and the
// arguments that turn its own approvals off.
func approvalsTable(b *strings.Builder) {
	b.WriteString("\n## Session IDs and approvals\n\n")
	b.WriteString("A restore or a resume gives the agent's own session ID to its resume command ([what comes back](../how-to/restore-after-reboot.md#what-comes-back)). The agent's hook can report a new ID, for example after `/clear`. The host uses an ID only when it has the agent's form below, or when the host chose the ID itself. It checks an ID when a hook reports it, and again before each resume, so it also checks an ID that an older helper saved. So a hook cannot add a flag to the resume command. Without a usable ID, a session with a command of its own runs that command again. Any other session runs the agent's continue command. The session's `holder.log` says why the host did not use an ID.\n\n")
	b.WriteString("A restore or a resume also refuses a command that turns the agent's own approvals off, unless the session's own command holds the same argument, with the same values. So `--allowedTools Read` that you typed does not allow `--allowedTools Bash`. The table lists these arguments:\n\n")
	b.WriteString("- A flag alone, such as `--yolo`, is a switch. `--flag=*` takes one value, any value. `--flag=a|b` takes one value and counts only with one of these, and `--flag!=a|b` with any value but these. `--flag=...` takes a list of values, up to the next argument that starts with `-`. A value can follow `=`, follow a short flag directly, or be the next argument. `{}` stands for a JSON object, so `--settings!={}` refuses a path to a settings file, which the host cannot read.\n")
	b.WriteString("- A text counts in any argument, in upper or lower case. The host also decodes an argument that is a JSON object, or a `key=value` override with a TOML value, and checks the keys and strings inside. So an escape such as `\\u0062` cannot hide a text. `key!=a|b` is that key with any value but these, and `key=*` is that key with any value.\n\n")
	b.WriteString("| Agent | Session ID form | Flags | Text |\n| --- | --- | --- | --- |\n")
	for _, a := range agents.All() {
		if a.IDPattern == "" && len(a.DangerFlags) == 0 && len(a.DangerText) == 0 {
			continue
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", a.Title, codeList([]string{a.IDPattern}), codeList(a.DangerFlags), codeList(a.DangerText))
	}
	b.WriteString("\n`pi` runs every tool without asking, so it has no approval flags and the sandbox wall is its only fence.\n")
}

// codeList writes items as code, separated by commas, or a dash for none.
func codeList(items []string) string {
	var out []string
	for _, s := range items {
		if s != "" {
			out = append(out, "`"+strings.ReplaceAll(s, "|", "\\|")+"`")
		}
	}
	if len(out) == 0 {
		return "—"
	}
	return strings.Join(out, ", ")
}

// installTable lists each agent's install command and how a host tells that
// it is logged in.
func installTable(b *strings.Builder) {
	fmt.Fprintf(b, "\n## Install and log in\n\n`%s agents install <agent> [<host>]` runs the vendor's install command in an unwalled session on the host for unwalled sessions (`--wall none`), and `%s agents login <agent> [<host>]` starts the agent's own login in a session. Both change files on the host, so they run unwalled and are recorded as downgrades. Walled sessions ignore host installs and run the pinned releases above instead. On hosts with a walled floor (`process`, `gvisor` or `microvm`), `host add`, `host doctor` and `setup` report each pinned release from `internal/agents/releases.toml` as ready with its version (`cached` or `fetched on first use`); the host-install check and its `agents install` hint appear only for unwalled hosts (`floor = none` or `--no-sandbox`). For walled sessions, keep model credentials outside the sandbox through the model gateway — Claude `setup-token`, Codex ChatGPT sign-in or bound API keys ([install agents](../how-to/install-agents.md), [pass secrets](../how-to/secrets.md#bound-secrets-in-a-sandbox)).\n\n", brand.Name, brand.Name)
	b.WriteString("| Agent | Install command | Log in with | Logged in when |\n| --- | --- | --- | --- |\n")
	for _, a := range agents.Installable() {
		s := a.Setup
		var when []string
		if len(s.LoginEnv) > 0 {
			when = append(when, codeOr(s.LoginEnv)+" is set")
		}
		if len(s.LoginStatus) > 0 {
			when = append(when, "`"+strings.Join(s.LoginStatus, " ")+"` exits 0")
		}
		if len(s.LoginFiles) > 0 {
			when = append(when, codeOr(s.LoginFiles)+" exists")
		}
		whenText, login := "unknown", "—"
		if len(when) > 0 {
			whenText = strings.Join(when, "; or ")
		}
		if s.Login != "" {
			login = "`" + s.Login + "`"
		}
		fmt.Fprintf(b, "| %s | [`%s`](%s) | %s | %s |\n", a.Title, strings.ReplaceAll(s.Install, "|", "\\|"), s.Source, login, whenText)
	}
}

// exitCodesPage lists the exit codes, from the table that the client uses,
// followed by the exit codes of exec, with the prose of help exit-codes.
func exitCodesPage() []byte {
	var b strings.Builder
	b.WriteString(header("Exit codes", "5"))
	fmt.Fprintf(&b, "%s `%s help exit-codes` prints the same table. [Scripting](../how-to/scripting.md) shows the JSON line.\n\n", prose(cli.ExitCodesIntro), brand.Name)
	b.WriteString("| Code | Kind | Meaning | Examples |\n| --- | --- | --- | --- |\n")
	for _, e := range cli.ExitCodes() {
		kind := ""
		if e.Code != 0 {
			kind = "`" + e.Kind.String() + "`"
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", e.Code, kind, e.Meaning, e.Examples)
	}
	b.WriteString("\n" + prose(cli.ExitCodesOutro) + "\n\n## `exec`\n\n" + prose(cli.ExecExitCodesIntro) + "\n\n")
	b.WriteString("| Case | Exit |\n| --- | --- |\n")
	for _, e := range cli.ExecExitCodes() {
		fmt.Fprintf(&b, "| %s | %s |\n", e.Case, e.Exit)
	}
	return []byte(b.String())
}

// conceptsPage lists the words that the tool uses, from the list that help
// concepts prints, with its prose.
func conceptsPage() []byte {
	var b strings.Builder
	b.WriteString(header("Concepts", "6"))
	fmt.Fprintf(&b, "%s `%s help concepts` prints the same list.\n\n", prose(cli.ConceptsIntro), brand.Name)
	b.WriteString("| Word | Meaning |\n| --- | --- |\n")
	for _, c := range cli.Concepts() {
		fmt.Fprintf(&b, "| %s | %s |\n", cell(c.Word), cell(sentence(c.Meaning)))
	}
	return []byte(b.String())
}

// topicPages adds a page for each help topic, <topic>.md
// (docs/contributing/cli-spec.md 8.3). A topic without a page here fails
// the run.
func topicPages(pages map[string][]byte) error {
	builders := map[string]func() []byte{"concepts": conceptsPage, "exit-codes": exitCodesPage}
	for _, c := range root().Commands() {
		if !cli.IsTopic(c) {
			continue
		}
		page, ok := builders[c.Name()]
		if !ok {
			return fmt.Errorf("the help topic %q has no reference page.\nTry: add a page for it to topicPages in cmd/docgen", c.Name())
		}
		pages[c.Name()+".md"] = page()
	}
	return nil
}

// indexPage is the reference section's home.
func indexPage() []byte {
	var b strings.Builder
	b.WriteString(header("Reference", ""))
	b.WriteString("Generated from the code, so it always matches the build.\n\n")
	b.WriteString("- [Commands](cli/_index.md): every command and flag.\n")
	b.WriteString("- [Configuration](config.md): `config.toml` and `hosts.toml`.\n")
	b.WriteString("- [Keys](keymap.md): the launcher's commands and keys.\n")
	b.WriteString("- [Agents](agents.md): the agent table.\n")
	b.WriteString("- [Exit codes](exit-codes.md): what each exit code means.\n")
	b.WriteString("- [Concepts](concepts.md): the words that the tool uses.\n")
	b.WriteString("- [Schemas](schemas.md): the JSON output shapes and their schemas.\n")
	return []byte(b.String())
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// codeOr writes names as code, joined with commas and a last "or".
func codeOr(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = "`" + n + "`"
	}
	if len(q) < 2 {
		return strings.Join(q, "")
	}
	return strings.Join(q[:len(q)-1], ", ") + " or " + q[len(q)-1]
}
