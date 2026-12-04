package tui

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/grant"
)

// The host can answer a start with a question (setup.go, folder.go, or
// grantAsk below). The question keeps the start, and the user's answer sends
// it again, or cancels it.

// startReq is one start of a session, from the new-session form or from the
// quick-start line. That form or line waits for the start, and shows how it
// went.
type startReq struct {
	host string
	// args are what to start. They keep the secrets of the start, so that
	// the start after an answer does not fetch them again.
	args client.NewArgs
	// answered is true once the start has read the user's answers about
	// setup scripts into args. A start after an answer keeps the answers
	// it has, with the new one in them. answers are those answers, so a
	// question can say what the user said before.
	answered      bool
	answers       client.SetupAnswers
	grantAnswered bool
	grantAnswers  client.GrantAnswers
	wallResolved  bool
	attach        bool
	resID         string          // placements.json reservation ID for auto-placed starts
	autoWall      string          // original wall selection before per-host resolution
	autoTried     map[string]bool // hosts already rejected on retryable start errors
	autoAttempt   int
	autoCandidate *client.Candidate        // chosen candidate from automatic placement
	autoBaseNeed  *api.Need                // base placement need before per-host override
	candidateMeta engine.CandidateRuleMeta // rule-derived failover candidates until host changes
	form          *newSession              // the form that started it, or nil
	line          *promptState             // the quick-start line that started it, or nil
}

// waiting returns the form or the quick-start line that started r, while it
// still waits for r. Both are nil after the user cancels the start with esc.
func (m *Model) waiting(r startReq) (*newSession, *promptState) {
	switch {
	case r.form != nil && r.form.starting && m.modal == r.form:
		return r.form, nil
	case r.line != nil && r.line.starting && m.prompt == r.line:
		return nil, r.line
	}
	return nil, nil
}

// startAgain closes a question about a start, and sends the start again with
// the answer in r.args. The form comes back, still starting, until the reply.
// When the host is gone, the start ends, and a toast says why.
func (m *Model) startAgain(r startReq) tea.Cmd {
	h := m.hostByName(r.host)
	if h == nil {
		return tea.Batch(m.cancelStart(r), m.toastErr(&client.UserError{Msg: "the host " + r.host + " is no longer in the list", Hint: "Add the host again, then start the session.", Code: "host_not_found", Kind: client.KindNotFound}))
	}
	m.modal = nil
	if r.form != nil {
		m.modal = r.form
	}
	return m.startSession(h, r)
}

// cancelStart closes a question about a start, and brings back what started
// it, ready to start again: the new-session form, or the quick-start line.
func (m *Model) cancelStart(r startReq) tea.Cmd {
	cmd := m.cancelPlacement(r.resID)
	m.modal = nil
	if r.form != nil {
		r.form.starting = false
		m.modal = r.form
	}
	if r.line != nil {
		r.line.starting = false
	}
	return cmd
}

// openStartQuestion checks whether msg carries a host or downgrade question
// and opens its modal while the caller is still waiting for the start.
func (m *Model) openStartQuestion(msg startedMsg, waited bool) (bool, tea.Cmd) {
	open := func(modal modal) (bool, tea.Cmd) {
		if !waited {
			return true, m.cancelPlacement(msg.resID)
		}
		cleanup := m.disposeModal()
		m.modal = modal
		return true, cleanup
	}
	if msg.downgradePrompt != nil {
		return open(newDowngradeAsk(msg.startReq, *msg.downgradePrompt))
	}
	if q, ok := client.FolderQuestionOf(msg.err); ok && !msg.args.MakeFolder {
		return open(&makeFolderAsk{startReq: msg.startReq, q: q})
	}
	if q, ok := client.GrantQuestionOf(msg.err); ok {
		return open(newGrantAsk(msg.startReq, q))
	}
	if q, ok := client.SetupQuestionOf(msg.err); ok {
		return open(&setupAsk{startReq: msg.startReq, q: q})
	}
	if ue, ok := setupCannotRun(msg.err); ok && msg.args.Setup != api.SetupSkip && waited {
		return open(&setupSkipAsk{startReq: msg.startReq, err: ue})
	}
	return false, nil
}

// grantAsk asks whether proposed network grants from a repository's
// .<name>/sandbox.toml may apply to sessions in that repository (spec 8.5).
// The answer is kept by host, repository and file SHA-256 in grant-trust.json,
// and the start runs again with NewArgs.GrantHash and NewArgs.GrantAnswers.
type grantAsk struct {
	startReq
	q      client.GrantQuestion
	sel    int
	chosen []bool
}

func newGrantAsk(r startReq, q client.GrantQuestion) *grantAsk {
	return &grantAsk{
		startReq: r,
		q:        q,
		chosen:   make([]bool, len(q.Allow)),
	}
}

func (g *grantAsk) past() client.GrantPast { return g.grantAnswers.Past(g.q) }

func (g *grantAsk) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "y":
		return g.submit(m, true)
	case "n":
		return g.submit(m, false)
	case "up", "k":
		if len(g.q.Allow) > 1 && g.sel > 0 {
			g.sel--
		}
		return nil
	case "down", "j":
		if len(g.q.Allow) > 1 && g.sel < len(g.q.Allow)-1 {
			g.sel++
		}
		return nil
	case "space", " ":
		if len(g.q.Allow) > 1 && g.sel >= 0 && g.sel < len(g.chosen) {
			g.chosen[g.sel] = !g.chosen[g.sel]
		}
		return nil
	case "enter":
		if len(g.q.Allow) > 1 {
			return g.submitChosen(m)
		}
		return nil
	case "esc", "q":
		return m.cancelStart(g.startReq)
	default:
		return nil
	}
}

func (g *grantAsk) submit(m *Model, allowAll bool) tea.Cmd {
	ans := make(map[string]bool, len(g.q.Allow))
	for _, target := range g.q.Allow {
		ans[target] = allowAll
	}
	return g.finish(m, ans)
}

func (g *grantAsk) submitChosen(m *Model) tea.Cmd {
	ans := make(map[string]bool, len(g.q.Allow))
	for i, target := range g.q.Allow {
		ans[target] = g.chosen[i]
	}
	return g.finish(m, ans)
}

type answerSavedMsg struct {
	req  startReq
	warn *client.UserError
	err  error
}

// rememberAndRestart persists a setup or grant answer before restarting the
// session so a fast attach handoff cannot cancel persistence or drop warnings.
func (m *Model) rememberAndRestart(r startReq, save func(ctx context.Context) (*client.UserError, error)) tea.Cmd {
	m.modal = nil
	if r.form != nil {
		m.modal = r.form
	}
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		if ctx.Err() != nil {
			return nil
		}
		warn, err := save(ctx)
		return answerSavedMsg{req: r, warn: warn, err: err}
	})
}

func (m *Model) onAnswerSaved(msg answerSavedMsg) tea.Cmd {
	var cmds []tea.Cmd
	if msg.err != nil {
		cmds = append(cmds, m.toastErr(msg.err))
	} else if msg.warn != nil {
		cmds = append(cmds, m.toastSetupWarn(msg.warn))
	}
	form, line := m.waiting(msg.req)
	if (msg.req.form != nil || msg.req.line != nil) && form == nil && line == nil {
		cmds = append(cmds, m.cancelPlacement(msg.req.resID))
		return tea.Batch(cmds...)
	}
	cmds = append(cmds, m.startAgain(msg.req))
	return tea.Batch(cmds...)
}

func (g *grantAsk) finish(m *Model, ans map[string]bool) tea.Cmd {
	r := g.startReq
	r.args = client.AnswerGrants(r.args, g.q, ans)
	r.grantAnswers = r.grantAnswers.Answered(g.q, ans)
	be, host, repo, hash := m.be, g.host, g.q.Repo, g.q.Hash
	return m.rememberAndRestart(r, func(ctx context.Context) (*client.UserError, error) {
		return be.RememberGrants(ctx, host, repo, hash, ans)
	})
}

func formatGrantDisplay(raw string) string {
	clean := client.CleanLine(raw)
	dh := grant.FormatHost(clean)
	if dh.IsIDN && dh.Unicode != "" && dh.Unicode != dh.ASCII {
		return fmt.Sprintf("%s (%s)", dh.Unicode, dh.ASCII)
	}
	return clean
}

func (g *grantAsk) view(m *Model) string {
	w := m.dialogWidth()
	h := m.hostByName(g.host)
	repo := g.q.Repo
	if h != nil {
		repo = homePath(h, repo)
	}
	repo = client.ShowPath(repo)
	file := client.ShowPath(g.q.File)
	short := client.ShortGrantHash(g.q.Hash)

	var first string
	if g.past() == client.GrantChanged {
		first = fmt.Sprintf("%s in %s on %s changed after you answered for it (%s).", file, repo, g.host, short)
	} else {
		first = fmt.Sprintf("The repository %s on %s proposes network grants in %s (%s).", repo, g.host, file, short)
	}

	body := make([]string, 1, 16)
	body = append(body, wrap(first, w-4)...)
	body = append(body, "")
	for i, target := range g.q.Allow {
		label := formatGrantDisplay(target)
		if len(g.q.Allow) > 1 {
			mark := "[ ]"
			if g.chosen[i] {
				mark = "[x]"
			}
			prefix := "  "
			if i == g.sel {
				prefix = "> "
			}
			body = append(body, prefix+mark+" "+label)
		} else {
			body = append(body, "  "+label)
		}
	}
	body = append(body, "")
	lines := []string{
		"Say yes only for hosts this session should reach. Your answer is kept for this version of " + file + " on " + g.host + "; any change asks again.",
	}
	if g.q.Kept != "" {
		lines = append(lines, client.CleanPath(g.q.Kept))
	}
	for _, l := range lines {
		body = append(body, wrap(l, w-4)...)
		body = append(body, "")
	}
	hints := []hint{{"y", "allow"}, {"n", "refuse"}, {"esc", "cancel"}}
	if len(g.q.Allow) > 1 {
		hints = []hint{{"space", "toggle"}, {"enter", "confirm"}, {"y", "allow all"}, {"n", "refuse all"}, {"esc", "cancel"}}
	}
	return sheet(w, "Allow repository network grants?", "", hints, trimBlank(body), toneNormal)
}
