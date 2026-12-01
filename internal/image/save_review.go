package image

import (
	_ "embed"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

//go:embed review.toml
var reviewTOML []byte

var saveRefRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidateSaveRef checks that ref matches spec 21.3's saved-image reference
// grammar (^[a-z0-9][a-z0-9._-]{0,63}$) and does not shadow "default".
func ValidateSaveRef(ref string) error {
	if !saveRefRE.MatchString(ref) {
		return &Error{
			Code:    "bad_value",
			Message: fmt.Sprintf("invalid image name %q", ref),
			Hint:    "Use 1 to 64 lowercase letters, digits, dots, underscores or hyphens, starting with a letter or digit (for example devtools).",
		}
	}
	if ref == DefaultName {
		return &Error{
			Code:    "bad_value",
			Message: fmt.Sprintf("image name %q is reserved for the default image", ref),
			Hint:    "Pick another name, such as devtools.",
		}
	}
	return nil
}

// ReviewRule is one compiled entry from internal/image/review.toml.
type ReviewRule struct {
	ID           string   `toml:"id"`
	Category     string   `toml:"category"`
	Reason       string   `toml:"reason"`
	Source       string   `toml:"source"`
	Check        string   `toml:"check"`
	Patterns     []string `toml:"patterns"`
	HomePatterns []string `toml:"home_patterns"`
}

type reviewFile struct {
	Rules []ReviewRule `toml:"rule"`
}

var (
	reviewOnce  sync.Once
	reviewRules []ReviewRule
	errReview   error
)

// ReviewRules returns the compiled rules from embedded review.toml.
func ReviewRules() ([]ReviewRule, error) {
	reviewOnce.Do(func() {
		var rf reviewFile
		if err := toml.Unmarshal(reviewTOML, &rf); err != nil {
			errReview = fmt.Errorf("image: decode review.toml: %w", err)
			return
		}
		if len(rf.Rules) == 0 {
			errReview = errors.New("image: review.toml defines no rules")
			return
		}
		for _, r := range rf.Rules {
			if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Category) == "" || strings.TrimSpace(r.Reason) == "" {
				errReview = fmt.Errorf("image: review.toml rule %q missing id, category or reason", r.ID)
				return
			}
			if strings.TrimSpace(r.Source) == "" {
				errReview = fmt.Errorf("image: review.toml rule %q missing source link", r.ID)
				return
			}
		}
		reviewRules = rf.Rules
	})
	return reviewRules, errReview
}

// SaveExcludeConfig describes the session-specific paths excluded from a saved
// image in addition to the fixed spec 21.3 exclusions. Both guest init and the
// host converter enforce the same matcher independently.
type SaveExcludeConfig struct {
	GuestHome      string
	WorkspaceGuest string
	StateDirs      []string
	CacheDirs      []string
	DecoyPaths     []string
}

// SaveExcluder matches guest paths that must be omitted from a saved image.
// Construct once with NewSaveExcluder before walking a filesystem or tar.
type SaveExcluder struct {
	homes      []string
	workspaces []string
	stateDirs  []string // relative under a home
	cacheDirs  []string // relative under a home
	loginFiles []string // relative under a home
	decoyPaths []string // absolute clean paths
	helperOpt  string
}

// privateHomeFolders matches the paste guard's private folders (spec 7.6, 21.3).
var privateHomeFolders = []string{".ssh", ".aws", ".config", ".gnupg", ".kube", ".docker", "Library/Keychains"}

// NewSaveExcluder compiles the fixed and session-specific exclusion lists once
// so filesystem walks and tar filters do not rebuild them per entry.
func NewSaveExcluder(cfg SaveExcludeConfig) *SaveExcluder {
	ex := &SaveExcluder{
		helperOpt: "/opt/" + brand.Name,
	}
	ex.homes = collectUniqueAbsPaths(api.DefaultGuestHome, cfg.GuestHome)
	ex.workspaces = collectUniqueAbsPaths("/work", cfg.WorkspaceGuest)

	stateSeen := map[string]bool{}
	addState := func(raw string) {
		if rel := cleanRelHome(raw); rel != "" && !stateSeen[rel] {
			stateSeen[rel] = true
			ex.stateDirs = append(ex.stateDirs, rel)
		}
	}
	for _, s := range cfg.StateDirs {
		addState(s)
	}
	for _, a := range agents.All() {
		for _, s := range a.StateDirs {
			addState(s)
		}
	}

	cacheSeen := map[string]bool{}
	addCache := func(raw string) {
		if rel := cleanRelHome(raw); rel != "" && !cacheSeen[rel] {
			cacheSeen[rel] = true
			ex.cacheDirs = append(ex.cacheDirs, rel)
		}
	}
	for _, c := range cfg.CacheDirs {
		addCache(c)
	}
	defaults, err := sandbox.DefaultCachePaths()
	if err != nil {
		panic("image: load built-in caches.toml: " + err.Error())
	}
	for _, c := range defaults {
		addCache(c)
	}

	loginSeen := map[string]bool{}
	for _, a := range agents.All() {
		if a.Setup == nil {
			continue
		}
		for _, raw := range a.Setup.LoginFiles {
			rel := cleanRelHome(strings.TrimPrefix(strings.TrimSpace(raw), "~/"))
			if rel != "" && !loginSeen[rel] {
				loginSeen[rel] = true
				ex.loginFiles = append(ex.loginFiles, rel)
			}
		}
	}

	decoySeen := map[string]bool{}
	for _, raw := range cfg.DecoyPaths {
		if abs := cleanAbsGuestPath(raw); abs != "" && !decoySeen[abs] {
			decoySeen[abs] = true
			ex.decoyPaths = append(ex.decoyPaths, abs)
		}
	}
	return ex
}

// ShouldExcludeSavePath reports whether guestPath must be omitted from a saved
// image under spec 21.3, returning a human-readable reason when excluded.
func ShouldExcludeSavePath(guestPath string, cfg SaveExcludeConfig) (reason string, excluded bool) {
	return NewSaveExcluder(cfg).Match(guestPath)
}

// Match reports whether raw must be omitted from a saved image under spec 21.3.
func (e *SaveExcluder) Match(raw string) (string, bool) {
	p := cleanAbsGuestPath(raw)
	if p == "" || p == "/" {
		return "", false
	}
	if why, ok := e.matchSystem(p); ok {
		return why, true
	}
	for _, d := range e.decoyPaths {
		if pathUnder(p, d) {
			return "decoy", true
		}
	}
	return e.matchHomePaths(p)
}

func (e *SaveExcluder) matchSystem(p string) (string, bool) {
	for _, vfs := range []string{"/proc", "/sys", "/dev"} {
		if pathUnder(p, vfs) {
			return "virtual filesystem", true
		}
	}
	for _, ws := range e.workspaces {
		if pathUnder(p, ws) {
			return "session workspace", true
		}
	}
	if pathUnder(p, "/mnt") {
		return "mounted folder", true
	}
	if pathUnder(p, "/tmp") || pathUnder(p, "/var/tmp") {
		return "temporary folder", true
	}
	if pathUnder(p, "/run") {
		return "runtime folder", true
	}
	if pathUnder(p, "/opt/agents") {
		return "agents disk", true
	}
	if pathUnder(p, e.helperOpt) {
		return "helper files", true
	}
	return "", false
}

func (e *SaveExcluder) matchHomePaths(p string) (string, bool) {
	for _, home := range e.homes {
		rel, ok := relUnder(p, home)
		if !ok {
			continue
		}
		if why, hit := e.matchInAgentHome(rel); hit {
			return why, true
		}
	}
	if rel, ok := relUnder(p, "/root"); ok {
		if why, hit := e.matchLoginOrPrivate(rel); hit {
			return why, true
		}
	}
	// Also omit agent LoginFiles in any /home/<user>/ directory.
	if rest, ok := relUnder(p, "/home"); ok {
		if _, sub, hasSlash := strings.Cut(rest, "/"); hasSlash && sub != "" {
			for _, lf := range e.loginFiles {
				if pathUnderRel(sub, lf) {
					return "agent login file", true
				}
			}
		}
	}
	return "", false
}

func (e *SaveExcluder) matchInAgentHome(rel string) (string, bool) {
	for _, sd := range e.stateDirs {
		if pathUnderRel(rel, sd) {
			return "agent state", true
		}
	}
	for _, cd := range e.cacheDirs {
		if pathUnderRel(rel, cd) {
			return "kept cache", true
		}
	}
	return e.matchLoginOrPrivate(rel)
}

func (e *SaveExcluder) matchLoginOrPrivate(rel string) (string, bool) {
	for _, lf := range e.loginFiles {
		if pathUnderRel(rel, lf) {
			return "agent login file", true
		}
	}
	for _, pf := range privateHomeFolders {
		if pathUnderRel(rel, pf) {
			return "private folder", true
		}
	}
	if isPasteGuardPrivateName(path.Base(rel)) {
		return "private file", true
	}
	return "", false
}

// isPasteGuardPrivateName mirrors internal/client/paste_guard.go's privateName
// rules with Unicode case folding (spec 7.6 & 21.3).
func isPasteGuardPrivateName(name string) bool {
	switch {
	case strings.EqualFold(name, ".env"):
		return true
	case foldPrefix(name, ".env.") && !isEnvTemplateName(name):
		return true
	case foldSuffix(name, ".pem"):
		return true
	case foldSuffix(name, ".key"):
		return true
	case foldPrefix(name, "id_"):
		return true
	case foldPrefix(name, "credentials"):
		return true
	default:
		return false
	}
}

func isEnvTemplateName(name string) bool {
	for _, t := range []string{".env.example", ".env.sample", ".env.template"} {
		if strings.EqualFold(name, t) {
			return true
		}
	}
	return false
}

func foldPrefix(s, prefix string) bool {
	r, p := []rune(s), []rune(prefix)
	return len(r) >= len(p) && strings.EqualFold(string(r[:len(p)]), prefix)
}

func foldSuffix(s, suffix string) bool {
	r, p := []rune(s), []rune(suffix)
	return len(r) >= len(p) && strings.EqualFold(string(r[len(r)-len(p):]), suffix)
}

// MatchReviewChanges evaluates every path in changes against embedded
// review.toml, extra PATH directories and setuid/setgid flags, returning a
// sorted, deduplicated slice of flagged changes (spec 21.3 step 6).
func MatchReviewChanges(changes []string, setuidPaths map[string]bool, guestHome string, pathDirs []string) ([]api.ImageSaveFlagged, error) {
	rules, err := ReviewRules()
	if err != nil {
		return nil, err
	}
	homes := collectUniqueAbsPaths("/root", api.DefaultGuestHome, guestHome)
	extraPathDirs := cleanPathDirs(pathDirs)
	setuidReason := "setuid or setgid bit set"
	for _, r := range rules {
		if r.Check == "setuid" && r.Reason != "" {
			setuidReason = r.Reason
		}
	}

	seen := map[string]bool{}
	var out []api.ImageSaveFlagged
	add := func(p, cat, reason string) {
		key := p + "\x00" + cat
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, api.ImageSaveFlagged{Path: p, Category: cat, Reason: reason})
	}

	for _, raw := range changes {
		p := cleanAbsGuestPath(raw)
		if p == "" || p == "/" {
			continue
		}
		matched := false
		for _, r := range rules {
			if r.Check == "setuid" {
				continue
			}
			if ruleMatchesPath(r, p, homes) {
				add(p, r.Category, r.Reason)
				matched = true
				break
			}
		}
		if !matched && matchesExtraPathDir(p, extraPathDirs) {
			add(p, "path", "file in PATH")
		}
		if setuidPaths[p] {
			add(p, "setuid", setuidReason)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Category < out[j].Category
	})
	return out, nil
}

func ruleMatchesPath(r ReviewRule, p string, homes []string) bool {
	for _, pat := range r.Patterns {
		if matchReviewPattern(pat, p) {
			return true
		}
	}
	if len(r.HomePatterns) == 0 {
		return false
	}
	for _, rel := range candidateHomeRels(p, homes) {
		for _, pat := range r.HomePatterns {
			if matchReviewPattern(pat, rel) {
				return true
			}
		}
	}
	return false
}

func candidateHomeRels(p string, homes []string) []string {
	var out []string
	for _, h := range homes {
		if rel, ok := relUnder(p, h); ok && !slices.Contains(out, rel) {
			out = append(out, rel)
		}
	}
	if rest, ok := relUnder(p, "/home"); ok {
		if _, sub, hasSlash := strings.Cut(rest, "/"); hasSlash && sub != "" && !slices.Contains(out, sub) {
			out = append(out, sub)
		}
	}
	return out
}

func matchReviewPattern(pat, target string) bool {
	if prefix, ok := strings.CutSuffix(pat, "/**"); ok {
		return target != prefix && strings.HasPrefix(target, prefix+"/")
	}
	return target == pat
}

func cleanPathDirs(dirs []string) []string {
	var out []string
	for _, d := range dirs {
		c := cleanAbsGuestPath(d)
		if c == "" || c == "/" || slices.Contains(out, c) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func matchesExtraPathDir(p string, dirs []string) bool {
	for _, d := range dirs {
		if p != d && strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func collectUniqueAbsPaths(raws ...string) []string {
	var out []string
	for _, raw := range raws {
		if c := cleanAbsGuestPath(raw); c != "" && c != "/" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

func cleanAbsGuestPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return path.Clean(s)
}

func cleanRelHome(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	c := path.Clean(strings.TrimPrefix(s, "/"))
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return ""
	}
	return c
}

func pathUnder(p, root string) bool     { return p == root || strings.HasPrefix(p, root+"/") }
func pathUnderRel(rel, sub string) bool { return rel == sub || strings.HasPrefix(rel, sub+"/") }

func relUnder(p, dir string) (string, bool) {
	rel, ok := strings.CutPrefix(p, dir+"/")
	return rel, ok && rel != ""
}
