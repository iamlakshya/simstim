package host

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall"
)

// Repository sandbox file (isolation spec 6.1 step 4 and 8.5).
// A repository may commit .<name>/sandbox.toml. Because it comes from the
// repository's authors, it is untrusted:
//   - The host reads it from the host's working tree before any sandbox starts.
//   - It may only narrow the wall level, preset, unknown action, LAN setting
//     and deny list; any attempt to loosen them is ignored with a note.
//   - It may not contain [classifier], [lock], or host, profile, mount, secret
//     or SSH key settings.
//   - Its network.allow entries are proposals returned as CodeGrantQuestion
//     bound to the file's SHA-256 until matching answers arrive in NewArgs.

// applyRepoSandboxFile reads .<name>/sandbox.toml from the repository (either
// the laptop-read bytes sent for a seeded/mirrored start, or the host's
// working tree at a.Cwd — never both), applies immediate narrowing rules,
// records informational notes for ignored loosening requests, and returns
// CodeGrantQuestion when proposed network.allow entries lack matching answers
// for the file's SHA-256.
func applyRepoSandboxFile(a NewArgs) (NewArgs, []string, error) {
	// Never trust a client-supplied repo_file layer; only the host creates one
	// after validating .<name>/sandbox.toml and hash-bound grant answers.
	a.Layers = stripRepoFileLayers(a.Layers)
	if a.SeedWorkspace {
		sf, err := parseProvidedSandboxFile(a)
		if err != nil || sf == nil {
			return a, nil, err
		}
		return applySandboxFileRules(a, sf)
	}
	hostSF, err := readHostRepoSandboxFile(a.Cwd)
	if err != nil {
		return a, nil, err
	}
	if hostSF != nil {
		return applySandboxFileRules(a, hostSF)
	}
	if a.RepoSandboxFile != nil {
		sf, err := parseProvidedSandboxFile(a)
		if err != nil || sf == nil {
			return a, nil, err
		}
		return applySandboxFileRules(a, sf)
	}
	return a, nil, nil
}

func readHostRepoSandboxFile(rawCwd string) (*repoSandboxFile, error) {
	raw := strings.TrimSpace(rawCwd)
	if raw == "" || raw == "~" {
		return nil, nil
	}
	cwd := expandHome(raw)
	clean := filepath.Clean(cwd)
	hostHome, _ := os.UserHomeDir()
	if clean == "/" || (hostHome != "" && clean == filepath.Clean(hostHome)) {
		return nil, nil
	}
	if !isExistingDir(cwd) {
		return nil, nil
	}
	repo, top, err := repoOf(cwd)
	if err != nil {
		return nil, err
	}
	return readSandboxFile(repo, top)
}

func applySandboxFileRules(a NewArgs, sf *repoSandboxFile) (NewArgs, []string, error) {
	var notes []string
	a, notes = applySandboxFileWall(a, sf, notes)
	if !isNetworkWalled(a.Wall) {
		if sf.Preset != "" || sf.Unknown != "" || sf.LAN != nil || len(sf.Deny) > 0 || len(sf.Allow) > 0 {
			w := a.Wall
			if w == "" {
				w = api.LevelNone
			}
			notes = append(notes, fmt.Sprintf("%s network and preset rules apply only to walled sessions; ignored on wall %q", sf.Rel, w))
		}
		return a, notes, nil
	}
	a, notes = applySandboxFileNarrowing(a, sf, notes)
	var approved []string
	if len(sf.Allow) > 0 {
		answers, matched, changed := resolveGrantAnswers(a, sf.Repo, sf.Hash, sf.Allow)
		if !matched {
			return a, nil, grantQuestionError(sf, notes, changed)
		}
		a.NetworkAllow = slices.Clone(a.NetworkAllow)
		for _, target := range sf.Allow {
			if answers[target] {
				approved = append(approved, target)
				if !slices.Contains(a.NetworkAllow, target) {
					a.NetworkAllow = append(a.NetworkAllow, target)
				}
			}
		}
	}
	a = appendRepoFileLayer(a, sf, approved)
	return a, notes, nil
}

func applySandboxFileWall(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string) {
	if sf.Wall == "" {
		return a, notes
	}
	curWall := effectiveWallLevel(a.Wall)
	reqWall, _ := wall.ParseLevel(sf.Wall)
	switch {
	case reqWall == wall.None:
		notes = append(notes, fmt.Sprintf("%s asked for sandbox.wall = %q; a repository file can only raise the wall level, so it was ignored", sf.Rel, sf.Wall))
	case reqWall > curWall:
		prev := a.Wall
		if prev == "" {
			prev = api.LevelNone
		}
		a.Wall = reqWall.String()
		if a.Downgrade {
			if a.WallFloor == "" {
				a.Downgrade, a.DowngradedFrom = false, ""
			} else if fl, err := wall.ParseLevel(a.WallFloor); err == nil && reqWall >= fl {
				a.Downgrade, a.DowngradedFrom = false, ""
			}
		}
		notes = append(notes, fmt.Sprintf("%s raised wall from %s to %s", sf.Rel, prev, a.Wall))
	case reqWall < curWall:
		notes = append(notes, fmt.Sprintf("%s asked for sandbox.wall = %q, which would lower %s; ignored", sf.Rel, sf.Wall, curWall.String()))
	}
	return a, notes
}

func applySandboxFileNarrowing(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string) {
	if sf.Preset != "" {
		curPreset := a.Preset
		if curPreset == "" {
			curPreset = api.DefaultSandboxPreset
		}
		switch {
		case sf.Preset == "open":
			if curPreset != "open" {
				notes = append(notes, fmt.Sprintf("%s asked for sandbox.preset = %q, which would loosen %s; ignored", sf.Rel, sf.Preset, curPreset))
			} else {
				notes = append(notes, fmt.Sprintf("%s asked for sandbox.preset = %q; a repository file can only tighten the preset, so it was ignored", sf.Rel, sf.Preset))
			}
		case presetStrictness(sf.Preset) > presetStrictness(curPreset):
			a.Preset = sf.Preset
		case presetStrictness(sf.Preset) < presetStrictness(curPreset):
			notes = append(notes, fmt.Sprintf("%s asked for sandbox.preset = %q, which would loosen %s; ignored", sf.Rel, sf.Preset, curPreset))
		}
	}
	if sf.Unknown != "" {
		curUnknown := a.NetworkUnknown
		if curUnknown == "" {
			curUnknown = api.DefaultNetworkUnknown
		}
		switch {
		case sf.Unknown == "allow":
			if curUnknown != "allow" {
				notes = append(notes, fmt.Sprintf("%s asked for network.unknown = %q, which would loosen %s; ignored", sf.Rel, sf.Unknown, curUnknown))
			} else {
				notes = append(notes, fmt.Sprintf("%s asked for network.unknown = %q; a repository file can only make unknown stricter, so it was ignored", sf.Rel, sf.Unknown))
			}
		case unknownStrictness(sf.Unknown) > unknownStrictness(curUnknown):
			a.NetworkUnknown = sf.Unknown
		case unknownStrictness(sf.Unknown) < unknownStrictness(curUnknown):
			notes = append(notes, fmt.Sprintf("%s asked for network.unknown = %q, which would loosen %s; ignored", sf.Rel, sf.Unknown, curUnknown))
		}
	}
	if sf.LAN != nil {
		if *sf.LAN {
			notes = append(notes, sf.Rel+" asked for network.lan = true; a repository file can only narrow network access, so it was ignored")
		} else {
			f := false
			a.NetworkLAN = &f
		}
	}
	if len(sf.Deny) > 0 {
		a.NetworkDeny = slices.Clone(a.NetworkDeny)
		for _, d := range sf.Deny {
			if !slices.Contains(a.NetworkDeny, d) {
				a.NetworkDeny = append(a.NetworkDeny, d)
			}
		}
	}
	return a, notes
}

func effectiveWallLevel(w string) wall.Level {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case "", api.LevelNone, "plain":
		return wall.None
	default:
		if lvl, err := wall.ParseLevel(w); err == nil {
			return lvl
		}
		return wall.None
	}
}

func isNetworkWalled(w string) bool {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	default:
		return false
	}
}

func presetStrictness(p string) int {
	switch p {
	case "balanced":
		return 1
	case "locked":
		return 2
	default:
		return 0
	}
}

func unknownStrictness(u string) int {
	switch u {
	case "allow":
		return 1
	case "classify":
		return 2
	case "ask":
		return 3
	case "deny":
		return 4
	default:
		return 0
	}
}

func resolveGrantAnswers(a NewArgs, repo, hash string, proposals []string) (answers map[string]bool, matched, changed bool) {
	if a.GrantHash != "" {
		if a.GrantHash != hash {
			return nil, false, true
		}
		if !allProposalsAnswered(a.GrantAnswers, proposals) {
			return nil, false, false
		}
		return a.GrantAnswers, true, false
	}
	if rec, ok := a.GrantTrust[repo]; ok {
		if rec.Hash != hash {
			return nil, false, rec.Hash != ""
		}
		if !allProposalsAnswered(rec.Answers, proposals) {
			return nil, false, false
		}
		return rec.Answers, true, false
	}
	return nil, false, false
}

func allProposalsAnswered(answers map[string]bool, proposals []string) bool {
	if len(answers) == 0 {
		return false
	}
	for _, p := range proposals {
		if _, ok := answers[p]; !ok {
			return false
		}
	}
	return true
}

func grantQuestionError(sf *repoSandboxFile, notes []string, changed bool) error {
	shortHash := sf.Hash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	msg := fmt.Sprintf("%s proposes network grants in %s (%s) and needs your answer", sf.Repo, sf.Rel, shortHash)
	if changed {
		msg = fmt.Sprintf("%s in %s changed (%s) after you answered for its proposed grants", sf.Rel, sf.Repo, shortHash)
	}
	return questionError(api.CodeGrantQuestion, msg,
		"Run in a terminal or the launcher to answer for this version of the file, or pass --allow.",
		api.GrantQuestion{
			Repo:  sf.Repo,
			File:  sf.Rel,
			Hash:  sf.Hash,
			Allow: slices.Clone(sf.Allow),
			Notes: slices.Clone(notes),
		})
}

func attachSessionNotes(info *SessionInfo, notes []string) *SessionInfo {
	if info != nil && len(notes) > 0 {
		info.Notes = append(info.Notes, notes...)
	}
	return info
}

func isExistingDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

const repoFileApprovedPrefix = "repo_file_approved:"

func stripRepoFileLayers(layers []api.Layer) []api.Layer {
	if len(layers) == 0 {
		return layers
	}
	out := make([]api.Layer, 0, len(layers))
	for _, l := range layers {
		if l.Kind != api.LayerRepoFile {
			out = append(out, l)
		}
	}
	return out
}

func appendRepoFileLayer(a NewArgs, sf *repoSandboxFile, approved []string) NewArgs {
	if len(a.Layers) == 0 {
		return a
	}
	layer := api.Layer{Kind: api.LayerRepoFile, Name: sf.Rel}
	if sf.Wall != "" || sf.Preset != "" {
		layer.Sandbox = &api.LayerSandbox{Wall: sf.Wall, Preset: sf.Preset}
	}
	var lan *bool
	if sf.LAN != nil && !*sf.LAN {
		f := false
		lan = &f
	}
	if sf.Unknown != "" || lan != nil || len(sf.Deny) > 0 {
		layer.Network = &api.LayerNetwork{
			Deny:    slices.Clone(sf.Deny),
			Unknown: sf.Unknown,
			LAN:     lan,
		}
	}
	for _, target := range approved {
		layer.Rules = append(layer.Rules, api.Rule{
			Action:    "allow",
			Door:      string(api.DoorNet),
			Target:    target,
			Layer:     api.LayerRepoFile,
			LayerName: sf.Rel,
			Source:    repoFileApprovedPrefix + sf.Hash,
		})
	}
	a.Layers = append(slices.Clone(a.Layers), layer)
	return a
}

func approvedRepoFileAllows(layers []api.Layer) map[string]bool {
	var out map[string]bool
	for _, l := range layers {
		if l.Kind != api.LayerRepoFile {
			continue
		}
		for _, r := range l.Rules {
			if r.Action == "allow" && strings.HasPrefix(r.Source, repoFileApprovedPrefix) {
				if out == nil {
					out = make(map[string]bool)
				}
				out[r.Target] = true
			}
		}
	}
	return out
}
