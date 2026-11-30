package cli

import (
	"encoding/hex"
	"path/filepath"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/bundle"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/schema"
)

func mapPullResult(hostName string, s client.Session, mode string, gitRes *client.PullBundleResult, convRes *schema.PullConversationResult) schema.PullResult {
	out := schema.PullResult{
		V:            schema.Version,
		Host:         hostName,
		ID:           s.ID,
		Address:      hostName + "/" + s.ID,
		Session:      s.Name,
		Mode:         mode,
		Conversation: convRes,
	}
	if gitRes == nil {
		return out
	}
	out.Branch = gitRes.Branch
	out.Into = gitRes.Into
	out.Head = gitRes.Head
	out.CommitHead = gitRes.CommitHead
	out.QuarantineRef = gitRes.QuarantineRef
	out.Commits = gitRes.Commits
	out.Dirty = gitRes.Dirty
	out.HasDirty = gitRes.HasDirty
	out.NothingNew = gitRes.NothingNew
	out.Applied = gitRes.Applied
	if gitRes.Ahead != "" {
		if n, err := strconv.Atoi(gitRes.Ahead); err == nil && n > 0 {
			out.Ahead = n
		}
	}
	if gitRes.Stat.Files > 0 {
		out.Stat = &schema.PullDiffStat{
			Files:      gitRes.Stat.Files,
			Insertions: gitRes.Stat.Insertions,
			Deletions:  gitRes.Stat.Deletions,
		}
	}
	return out
}

func mapPullConversationResult(res client.PullConversationResult, found, upToDate bool) *schema.PullConversationResult {
	return &schema.PullConversationResult{
		Agent:     res.AgentKind,
		Target:    res.LocalTarget,
		Files:     res.Files,
		SizeBytes: res.Bytes,
		Unchanged: res.Unchanged,
		UpToDate:  upToDate,
		Found:     found,
		Skipped:   slices.Clone(res.Skipped),
		Diverged:  slices.Clone(res.Diverged),
	}
}

func mapCopyResult(direction, hostName string, s client.Session, src, dst string, res client.CopyResult) schema.CopyResult {
	return schema.CopyResult{
		V:           schema.Version,
		Direction:   direction,
		Host:        hostName,
		ID:          s.ID,
		Address:     hostName + "/" + s.ID,
		Session:     s.Name,
		Source:      src,
		Destination: dst,
		Files:       res.Files,
		SizeBytes:   res.Bytes,
		Skipped:     slices.Clone(res.Skipped),
	}
}

func mapRemoveResult(hostName string, s client.Session, res api.DeleteResult) schema.RemoveResult {
	out := schema.RemoveResult{
		V:            schema.Version,
		Host:         hostName,
		ID:           s.ID,
		Address:      hostName + "/" + s.ID,
		Name:         s.Name,
		Deleted:      res.Deleted,
		WorktreeCode: res.WorktreeCode,
		WorktreeHint: res.WorktreeHint,
	}
	note, hint := client.WorktreeNote(hostName, res)
	if note != "" {
		out.Worktree = note
	}
	if hint != "" {
		out.WorktreeHint = hint
	}
	if len(res.Sessions) > 0 {
		out.Sessions = make([]schema.RemovedSession, len(res.Sessions))
		for i, cs := range res.Sessions {
			out.Sessions[i] = schema.RemovedSession{
				ID:      cs.ID,
				Name:    cs.Name,
				Address: hostName + "/" + cs.ID,
			}
		}
	}
	return out
}

func mapRenameResult(hostName string, s client.Session, newName string) schema.RenameResult {
	return schema.RenameResult{
		V:       schema.Version,
		Host:    hostName,
		ID:      s.ID,
		Address: hostName + "/" + s.ID,
		OldName: s.Name,
		Name:    newName,
	}
}

func mapSSHConfigWritten(cfgPath, khPath, userCfgPath, includeLine string, includeAdded, includePresent bool) schema.SSHConfigResult {
	return schema.SSHConfigResult{
		V:              schema.Version,
		Action:         "written",
		ConfigPath:     cfgPath,
		KnownHostsPath: khPath,
		UserConfigPath: userCfgPath,
		IncludeLine:    includeLine,
		IncludeAdded:   includeAdded,
		IncludePresent: includePresent,
	}
}

func mapSSHConfigRemoved(cfgPath, khPath, userCfgPath, includeLine string, removedInclude, removedDir bool) schema.SSHConfigResult {
	return schema.SSHConfigResult{
		V:              schema.Version,
		Action:         "removed",
		ConfigPath:     cfgPath,
		KnownHostsPath: khPath,
		UserConfigPath: userCfgPath,
		IncludeLine:    includeLine,
		RemovedInclude: removedInclude,
		RemovedDir:     removedDir,
	}
}

func mapAgentInstallInstalled(hostName string, a agents.Agent, c api.AgentCheck) schema.AgentInstallResult {
	check := schema.AgentCheck{
		Kind:      c.Kind,
		Title:     c.Title,
		Support:   c.Support,
		Installed: c.Installed,
		Path:      c.Path,
		OnPath:    c.OnPath,
		Login:     c.Login,
		LoginHow:  c.LoginHow,
	}
	return schema.AgentInstallResult{
		V:         schema.Version,
		Host:      hostName,
		Agent:     a.Kind,
		Title:     a.Title,
		Installed: true,
		Started:   false,
		Check:     &check,
	}
}

func mapAgentInstallStarted(hostName string, a agents.Agent, s client.Session, reinstall bool) schema.AgentInstallResult {
	item := mapSessionItem(hostName, s)
	item.Address = hostName + "/" + s.ID
	return schema.AgentInstallResult{
		V:         schema.Version,
		Host:      hostName,
		Agent:     a.Kind,
		Title:     a.Title,
		Installed: false,
		Started:   true,
		Reinstall: reinstall,
		Session:   &item,
	}
}

func mapDebugStartResult(hostName string, s client.Session, st api.DebugState) schema.DebugStartResult {
	var until *time.Time
	if st.Until != nil && !st.Until.IsZero() {
		t := st.Until.UTC()
		until = &t
	}
	return schema.DebugStartResult{
		V:          schema.Version,
		Host:       hostName,
		ID:         s.ID,
		Address:    hostName + "/" + s.ID,
		Session:    s.Name,
		Categories: nonNilStrings(st.Categories),
		UntilAt:    until,
		File:       st.File,
	}
}

func mapDebugStopResult(hostName string, s client.Session, st api.DebugState) schema.DebugStopResult {
	return schema.DebugStopResult{
		V:       schema.Version,
		Host:    hostName,
		ID:      s.ID,
		Address: hostName + "/" + s.ID,
		Session: s.Name,
		Stopped: st.Stopped,
		File:    st.File,
	}
}

func mapDebugSaveResult(hostName string, s client.Session, f api.DebugFile) schema.DebugSaveResult {
	return schema.DebugSaveResult{
		V:         schema.Version,
		Host:      hostName,
		ID:        s.ID,
		Address:   hostName + "/" + s.ID,
		Session:   s.Name,
		Path:      f.Path,
		SizeBytes: f.Size,
	}
}

func mapDebugProfileResult(hostName string, s client.Session, kind string, d time.Duration, f api.DebugFile) schema.DebugProfileResult {
	out := schema.DebugProfileResult{
		V:         schema.Version,
		Host:      hostName,
		ID:        s.ID,
		Address:   hostName + "/" + s.ID,
		Session:   s.Name,
		Kind:      kind,
		Path:      f.Path,
		SizeBytes: f.Size,
	}
	if kind == diag.ProfileCPU {
		out.DurationS = int(d / time.Second)
	}
	return out
}

func mapDebugBundleResult(res *bundle.Result) schema.DebugBundleResult {
	files := make([]schema.DebugBundleFile, len(res.Files))
	for i, f := range res.Files {
		files[i] = schema.DebugBundleFile{Name: f.Name, SizeBytes: f.Size}
	}
	replaced := make([]schema.DebugBundleCount, len(res.Counts))
	for i, c := range res.Counts {
		replaced[i] = schema.DebugBundleCount{Kind: c.Kind, Count: c.N}
	}
	var leftOut []schema.DebugBundleLeft
	if len(res.Left) > 0 {
		leftOut = make([]schema.DebugBundleLeft, len(res.Left))
		for i, l := range res.Left {
			leftOut[i] = schema.DebugBundleLeft{Name: l.Name, From: l.From, Why: l.Why}
		}
	}
	return schema.DebugBundleResult{
		V:               schema.Version,
		Path:            res.Path,
		SizeBytes:       res.Size,
		OverGitHubLimit: res.Size > bundle.GitHubMax,
		Files:           files,
		Replaced:        replaced,
		LeftOut:         leftOut,
		Notes:           slices.Clone(res.Notes),
	}
}

func mapDoctorTerminalResult(rep terminalProbeReport) schema.DoctorTerminalResult {
	caps := make([]schema.TerminalCapability, len(rep.caps))
	for i, c := range rep.caps {
		caps[i] = schema.TerminalCapability{
			ID:     c.id,
			Name:   c.name,
			OK:     c.ok,
			Detail: c.detail,
		}
	}
	return schema.DoctorTerminalResult{
		V:            schema.Version,
		Terminal:     rep.terminal,
		XTVersion:    rep.xtversion,
		Advisories:   slices.Clone(rep.advisories),
		Term:         rep.term,
		Colorterm:    rep.colorterm,
		Background:   rep.background,
		Capabilities: caps,
	}
}

func mapDoctorKeyEvent(p keys.Piece) schema.DoctorKeyEvent {
	kind := "key"
	switch p.Kind {
	case keys.Match:
		if p.Index == 0 {
			kind = "detach"
		} else {
			kind = "image_paste"
		}
	case keys.Paste:
		kind = "paste"
	case keys.Pass:
		kind = "key"
	}
	ev := schema.DoctorKeyEvent{
		V:       schema.Version,
		Kind:    kind,
		Quoted:  strconv.Quote(string(p.Raw)),
		Hex:     hex.EncodeToString(p.Raw),
		Release: p.Release,
	}
	if utf8.Valid(p.Raw) {
		ev.Text = string(p.Raw)
	}
	return ev
}

func mapConfigPathResult(dir string) schema.ConfigPathResult {
	return schema.ConfigPathResult{
		V:      schema.Version,
		Dir:    dir,
		Config: filepath.Join(dir, "config.toml"),
		Hosts:  filepath.Join(dir, "hosts.toml"),
	}
}
