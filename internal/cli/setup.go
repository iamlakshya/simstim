package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// startSession asks through the command's input policy while preserving the
// content-bound setup and repository-grant answers via engine.CreateSession
// (decision 0066).
func startSession(cmd *cobra.Command, conn *client.Conn, h client.Host, a client.NewArgs) (*client.Session, error) {
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	res, err := appFrom(cmd).engine.CreateSession(ctx, engine.CreateSessionRequest{
		Host:            h,
		Conn:            conn,
		Args:            a,
		Interactive:     prompts(cmd).on,
		RuntimeManifest: runtimeManifestFunc,
		RememberSetup:   cliRememberSetup,
		RememberGrants:  cliRememberGrants,
	}, sessionObserver(cmd))
	if err != nil {
		if res != nil {
			return res.Session, err
		}
		return nil, err
	}
	return res.Session, nil
}

func formatGrantTarget(raw string) string { return engine.FormatGrantTarget(raw) }

func skipNote(host string, q client.SetupQuestion, past client.SetupPast) string {
	return engine.SetupSkipNote(host, q, past)
}

func rememberAnswer(ctx context.Context, w io.Writer, host string, q client.SetupQuestion, run bool) error {
	warn, err := cliRememberSetup(ctx, host, q.Repo, run, q.Hash)
	printWarning(w, warn)
	return err
}

func askGrants(ctx context.Context, p *prompter, host string, q client.GrantQuestion, past client.GrantPast) (map[string]bool, error) {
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
		yes, err := p.confirm(ctx, qRepoGrants, "Allow "+label+"?", "an answer for the proposed network grants of "+repo)
		if err != nil {
			return nil, err
		}
		out[target] = yes
	}
	return out, nil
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

func askSetup(ctx context.Context, p *prompter, host string, q client.SetupQuestion, past client.SetupPast) (bool, error) {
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
	return p.confirm(ctx, qSetupScript, "Run it?", "an answer for the setup script of "+repo)
}

func askMakeFolder(ctx context.Context, p *prompter, host string, q client.FolderQuestion) (bool, error) {
	folder := client.ShowPath(q.Folder)
	host = shownShort(host)
	if p.on {
		fmt.Fprintf(p.out, "The folder %s does not exist on %s.\n", folder, host)
	}
	return p.confirm(ctx, qMakeFolder, "Make it?", fmt.Sprintf("a yes to make the folder %s, which does not exist on %s", folder, host))
}
