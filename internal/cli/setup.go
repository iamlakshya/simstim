package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

// startSession asks through the command's input policy while preserving the
// content-bound setup and repository-grant answers. A changed script or
// sandbox.toml asks again. With input off, a missing folder needs --mkdir,
// an untrusted script is skipped, and unapproved repository grant proposals
// are declined with a note.
func startSession(cmd *cobra.Command, conn *client.Conn, h client.Host, a client.NewArgs) (*client.Session, error) {
	var answers client.SetupAnswers
	warnings := stderrFor(cmd, jsonOn(cmd), "setup_answers")
	if a.Setup == "" {
		answers = client.LoadSetupAnswers(h.Name)
		printWarning(warnings, answers.Warning)
		answers.Apply(&a)
	}
	timeout := 60 * time.Second
	if a.Wall != "" && a.Wall != "none" && a.Wall != "plain" {
		// First walled start for a pinned agent may download and verify a large
		// release artefact into the host cache before starting the sandbox.
		timeout = 5 * time.Minute
	}
	grantWarnings := stderrFor(cmd, jsonOn(cmd), "grant_answers")
	grantAnswers := client.LoadGrantAnswers(h.Name)
	printWarning(grantWarnings, grantAnswers.Warning)
	grantAnswers.Apply(&a)

	p := prompts(cmd)
	if err := upgradeRuntimeOnStart(cmd, p, conn, h, a); err != nil {
		return nil, err
	}
	grantSkips := 0
	for {
		cctx, cancel := context.WithTimeout(cmd.Context(), timeout)
		s, err := conn.NewSession(cctx, a)
		cancel()
		if err == nil {
			emitSessionNotes(cmd, s)
			return s, nil
		}
		if q, ok := client.FolderQuestionOf(err); ok && !a.MakeFolder {
			if err := handleFolderQuestion(p, h.Name, q, &a); err != nil {
				return nil, err
			}
			continue
		}
		if q, ok := client.GrantQuestionOf(err); ok {
			if err := handleGrantQuestion(cmd, p, grantWarnings, h.Name, q, &a, &grantAnswers, &grantSkips, err); err != nil {
				return nil, err
			}
			continue
		}
		q, ok := client.SetupQuestionOf(err)
		if !ok || a.Setup != "" {
			return s, err
		}
		if err := handleSetupQuestion(cmd, p, warnings, h.Name, q, &a, &answers); err != nil {
			return nil, err
		}
	}
}

func emitSessionNotes(cmd *cobra.Command, s *client.Session) {
	if s == nil {
		return
	}
	for _, n := range s.Notes {
		note(cmd, "sandbox_file", n)
	}
}

func handleFolderQuestion(p *prompter, host string, q client.FolderQuestion, a *client.NewArgs) error {
	yes, err := askMakeFolder(p, host, q)
	if err != nil {
		return err
	}
	if !yes {
		return p.cancel()
	}
	if stopped(p.ctx) {
		return errInterrupted
	}
	a.MakeFolder = true
	return nil
}

func handleGrantQuestion(cmd *cobra.Command, p *prompter, warnings io.Writer, host string, q client.GrantQuestion, a *client.NewArgs, grantAnswers *client.GrantAnswers, skips *int, origErr error) error {
	past := grantAnswers.Past(q)
	if q.Kept != "" {
		note(cmd, "worktree_kept", fmt.Sprintf("On %s: %s", host, client.CleanPath(q.Kept)))
	}
	if !p.on {
		if *skips >= 2 {
			return origErr
		}
		*skips++
		note(cmd, "grants_skipped", grantSkipNote(host, q, past))
		*a = client.AnswerGrants(*a, q, denyAllGrants(q.Allow))
		return nil
	}
	ans, err := askGrants(p, host, q, past)
	if err != nil {
		return err
	}
	if stopped(p.ctx) {
		return errInterrupted
	}
	if err := rememberGrantAnswers(p.ctx, warnings, host, q, ans); err != nil {
		return err
	}
	*a = client.AnswerGrants(*a, q, ans)
	*grantAnswers = grantAnswers.Answered(q, ans)
	return nil
}

func handleSetupQuestion(cmd *cobra.Command, p *prompter, warnings io.Writer, host string, q client.SetupQuestion, a *client.NewArgs, answers *client.SetupAnswers) error {
	past := answers.Past(q)
	if q.Kept != "" {
		note(cmd, "worktree_kept", fmt.Sprintf("On %s: %s", host, client.CleanPath(q.Kept)))
	}
	if !p.on {
		note(cmd, "setup_skipped", skipNote(host, q, past))
		a.Setup = api.SetupSkip
		return nil
	}
	run, err := askSetup(p, host, q, past)
	if err != nil {
		return err
	}
	if stopped(p.ctx) {
		return errInterrupted
	}
	if err := rememberAnswer(p.ctx, warnings, host, q, run); err != nil {
		return err
	}
	*a = client.AnswerSetup(*a, q, run)
	*answers = answers.Answered(q, run)
	return nil
}

// rememberGrantAnswers keeps the hash-bound answers to a repository file's
// proposed grants and reports any recovery warning.
func rememberGrantAnswers(ctx context.Context, w io.Writer, host string, q client.GrantQuestion, ans map[string]bool) error {
	sctx, cancel := stopping(ctx)
	defer cancel()
	warn, err := client.RememberGrantsContext(sctx, host, q.Repo, q.Hash, ans)
	printWarning(w, warn)
	return err
}

func denyAllGrants(allow []string) map[string]bool {
	out := make(map[string]bool, len(allow))
	for _, target := range allow {
		out[target] = false
	}
	return out
}

func formatGrantTarget(raw string) string {
	clean := client.CleanLine(raw)
	dh := grant.FormatHost(clean)
	if dh.IsIDN && dh.Unicode != "" && dh.Unicode != dh.ASCII {
		return fmt.Sprintf("%s (%s)", dh.Unicode, dh.ASCII)
	}
	return clean
}

func grantSkipNote(host string, q client.GrantQuestion, past client.GrantPast) string {
	host = shownShort(host)
	short := client.ShortGrantHash(q.Hash)
	shown := make([]string, len(q.Allow))
	for i, target := range q.Allow {
		shown[i] = formatGrantTarget(target)
	}
	why := "you have not answered for this version on " + host
	if past == client.GrantChanged {
		why = "the file changed after you answered on " + host
	}
	return fmt.Sprintf("Skipping proposed network grants from %s (%s) in %s: %s (%s). Pass --allow to grant a host, or run in a terminal to answer.",
		client.ShowPath(q.File), short, client.ShowPath(q.Repo), strings.Join(shown, ", "), why)
}

func askGrants(p *prompter, host string, q client.GrantQuestion, past client.GrantPast) (map[string]bool, error) {
	repo := client.ShowPath(q.Repo)
	file := client.ShowPath(q.File)
	short := client.ShortGrantHash(q.Hash)
	host = shownShort(host)
	if p.on {
		if past == client.GrantChanged {
			fmt.Fprintf(p.out, "%s in %s on %s changed after you answered for it (%s):\n\n", file, repo, host, short)
		} else {
			fmt.Fprintf(p.out, "The repository %s on %s proposes network grants in %s (%s):\n\n", repo, host, file, short)
		}
		for _, target := range q.Allow {
			fmt.Fprintf(p.out, "    %s\n", formatGrantTarget(target))
		}
		fmt.Fprintf(p.out, "\nSay yes only for hosts this session should reach. The answer is kept for this\nversion of %s on %s; any change to the file asks again.\n\n", file, host)
	}
	out := make(map[string]bool, len(q.Allow))
	for _, target := range q.Allow {
		label := formatGrantTarget(target)
		yes, err := p.confirm(qRepoGrants, "Allow "+label+"?", "an answer for the proposed network grants of "+repo)
		if err != nil {
			return nil, err
		}
		out[target] = yes
	}
	return out, nil
}

// rememberAnswer keeps the hash that the user answered for, and reports a
// recovered answers file through the caller's human or JSON warning writer.
// Its owned context also ends at a signal, including one during a lock wait.
func rememberAnswer(ctx context.Context, w io.Writer, host string, q client.SetupQuestion, run bool) error {
	sctx, cancel := stopping(ctx)
	defer cancel()
	warn, err := client.RememberSetupContext(sctx, host, q.Repo, run, q.Hash)
	printWarning(w, warn)
	return err
}

func printWarning(w io.Writer, warn *client.UserError) {
	if warn != nil {
		fmt.Fprintf(w, "Warning: %s\nTry: %s\n", client.CleanLine(warn.Msg), client.CleanLine(warn.Hint))
	}
}

func setupValue(run bool) string {
	if run {
		return api.SetupRun
	}
	return api.SetupSkip
}

func skipNote(host string, q client.SetupQuestion, past client.SetupPast) string {
	host = shownShort(host)
	var why string
	switch past {
	case client.SetupChanged:
		why = "it changed after you trusted it on " + host
	case client.SetupUnchecked:
		why = "you trusted it on " + host + " before this version checked its content"
	case client.SetupNotTrusted:
		why = "you have not said that it may run on " + host
	}
	return fmt.Sprintf("Skipping the setup script of %s: %s. Pass --setup-script to run it.", client.ShowPath(q.Repo), why)
}

func askSetup(p *prompter, host string, q client.SetupQuestion, past client.SetupPast) (bool, error) {
	repo, script := client.ShowPath(q.Repo), client.ShowPath(q.Script)
	host = shownShort(host)
	if p.on {
		switch past {
		case client.SetupChanged:
			fmt.Fprintf(p.out, "The setup script of %s on %s changed after you trusted it:\n\n    %s\n\n", repo, host, script)
		case client.SetupUnchecked:
			fmt.Fprintf(p.out, "You trusted the setup script of %s on %s before this version checked its content:\n\n    %s\n\n", repo, host, script)
		case client.SetupNotTrusted:
			fmt.Fprintf(p.out, "The repository %s on %s has a setup script:\n\n    %s\n\n", repo, host, script)
		}
		if q.Walled {
			fmt.Fprintf(p.out, "It runs inside the sandbox before the agent, as user agent, under the session's\nnetwork policy. Say yes only for a repository you trust. The answer is kept for\nthis repository on %s until the script changes; --setup-script and\n--no-setup-script override it.\n\n", host)
		} else {
			fmt.Fprintf(p.out, "It runs in the session before the agent, as you, with the session's environment and\nsecrets. Say yes only for a repository you trust. The answer is kept for this\nrepository on %s until the script changes; --setup-script and --no-setup-script override it.\n\n", host)
		}
	}
	return p.confirm(qSetupScript, "Run it?", "an answer for the setup script of "+repo)
}

func askMakeFolder(p *prompter, host string, q client.FolderQuestion) (bool, error) {
	folder := client.ShowPath(q.Folder)
	host = shownShort(host)
	if p.on {
		fmt.Fprintf(p.out, "The folder %s does not exist on %s.\n", folder, host)
	}
	return p.confirm(qMakeFolder, "Make it?", fmt.Sprintf("a yes to make the folder %s, which does not exist on %s", folder, host))
}
