package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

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
			fmt.Fprintf(p.out, "    %s\n", engine.FormatGrantTarget(target))
		}
		fmt.Fprintf(p.out, "\nSay yes only for hosts this session should reach. The answer is kept for this\nversion of %s on %s; any change to the file asks again.\n\n", file, host)
	}
	out := make(map[string]bool, len(q.Allow))
	for _, target := range q.Allow {
		label := engine.FormatGrantTarget(target)
		yes, err := p.confirm(ctx, qRepoGrants, "Allow "+label+"?", "an answer for the proposed network grants of "+repo)
		if err != nil {
			return nil, err
		}
		out[target] = yes
	}
	return out, nil
}

func printWarning(w io.Writer, warn *client.UserError) {
	if warn == nil {
		return
	}
	msg := client.CleanLine(warn.Msg)
	if hint := strings.TrimSpace(client.CleanLine(warn.Hint)); hint != "" {
		fmt.Fprintf(w, "Warning: %s\nTry: %s\n", msg, hint)
		return
	}
	fmt.Fprintf(w, "Warning: %s\n", msg)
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
