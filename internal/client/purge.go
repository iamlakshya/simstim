package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
)

// RootStepRecord records root steps applied to a host so `host rm --purge`
// can run, print or skip their undo script (isolation spec 14.4.5, 14.12).
type RootStepRecord struct {
	Host         string    `json:"host"`
	User         string    `json:"user,omitempty"`
	Steps        []string  `json:"steps,omitempty"`
	UndoScript   string    `json:"undo_script,omitempty"`
	UndoPath     string    `json:"undo_path,omitempty"`
	ScriptSHA256 string    `json:"script_sha256,omitempty"`
	Mode         string    `json:"mode,omitempty"`
	AppliedAt    time.Time `json:"applied_at,omitempty"`
}

// RootStepsPath returns the laptop path of host's recorded root steps.
func RootStepsPath(hostName string) string { return DefaultStore().RootStepsPath(hostName) }

const maxRootStepsBytes = 1 << 20

// LoadRootSteps reads host's recorded root steps under s. Returns
// (zero, false, nil) when no record exists.
func (s *Store) LoadRootSteps(hostName string) (RootStepRecord, bool, error) {
	p := s.RootStepsPath(hostName)
	b, err := readBoundedRegularFile(p, maxRootStepsBytes)
	if errors.Is(err, os.ErrNotExist) {
		return RootStepRecord{}, false, nil
	}
	if err != nil {
		return RootStepRecord{}, false, fmt.Errorf("read %s: %w", p, err)
	}
	var rec RootStepRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return RootStepRecord{}, false, fmt.Errorf("parse %s: %w", p, err)
	}
	return rec, true, nil
}

// LoadRootSteps reads host's recorded root steps. Returns (zero, false, nil)
// when no record exists.
func LoadRootSteps(hostName string) (RootStepRecord, bool, error) {
	return DefaultStore().LoadRootSteps(hostName)
}

// SaveRootSteps atomically saves a host's root-step record under s with mode 0600.
func (s *Store) SaveRootSteps(rec RootStepRecord) error {
	return s.saveRootStepsContext(context.Background(), rec)
}

func (s *Store) saveRootStepsContext(ctx context.Context, rec RootStepRecord) error {
	if rec.AppliedAt.IsZero() {
		rec.AppliedAt = s.now().UTC()
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encode root-steps record: %w", err)
	}
	b = append(b, '\n')
	return writePrivateAtomicContext(ctx, s.RootStepsPath(rec.Host), b)
}

// SaveRootSteps atomically saves a host's root-step record with mode 0600.
func SaveRootSteps(rec RootStepRecord) error { return DefaultStore().SaveRootSteps(rec) }

// RecordRootStepsContext merges rec into any earlier RootStepRecord for
// rec.Host under s while holding an exclusive file lock (spec 14.4.3, 14.4.5).
func (s *Store) RecordRootStepsContext(ctx context.Context, rec RootStepRecord) error {
	p := s.RootStepsPath(rec.Host)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("make %s: %w", filepath.Dir(p), err)
	}
	unlock, err := lockPathContext(ctx, p+".lock", 10*time.Second, true)
	if err != nil {
		return fmt.Errorf("lock root-steps record: %w", err)
	}
	defer unlock()
	prev, ok, err := s.LoadRootSteps(rec.Host)
	if err != nil {
		return err
	}
	if ok && (prev.User == "" || rec.User == "" || prev.User == rec.User) {
		rec = mergeRootStepRecords(prev, rec)
	}
	return s.saveRootStepsContext(ctx, rec)
}

// RecordRootSteps merges rec into any earlier RootStepRecord for rec.Host
// under s (preserving earlier step IDs and placing new undo lines before
// earlier undo lines) and writes the result atomically with mode 0600 (spec 14.4.3, 14.4.5).
func (s *Store) RecordRootSteps(rec RootStepRecord) error {
	return s.RecordRootStepsContext(context.Background(), rec)
}

// RecordRootSteps delegates to the default Store.
func RecordRootSteps(rec RootStepRecord) error { return DefaultStore().RecordRootSteps(rec) }

func mergeRootStepRecords(prev, next RootStepRecord) RootStepRecord {
	merged := next
	if merged.User == "" {
		merged.User = prev.User
	}
	if merged.UndoPath == "" {
		merged.UndoPath = prev.UndoPath
	}
	steps := make([]string, 0, len(prev.Steps)+len(next.Steps))
	seen := make(map[string]bool, len(prev.Steps)+len(next.Steps))
	for _, s := range append(append([]string{}, prev.Steps...), next.Steps...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		steps = append(steps, s)
	}
	merged.Steps = steps
	merged.UndoScript = MergeRootUndoScripts(prev.UndoScript, next.UndoScript)
	return merged
}

// MergeRootUndoScripts places undo lines from next before earlier undo lines
// from prev, keeping one header and one footer (isolation spec 14.4.3).
func MergeRootUndoScripts(prev, next string) string {
	if strings.TrimSpace(prev) == "" {
		return next
	}
	if strings.TrimSpace(next) == "" {
		return prev
	}
	header, nextBody, footer := splitRootUndoScript(next)
	_, prevBody, prevFooter := splitRootUndoScript(prev)
	if footerHasNitroJournalGuard(prevFooter) && !footerHasNitroJournalGuard(footer) {
		footer = prevFooter
	}
	if footerUsesRC(footer) && !slices.Contains(header, "_rc=0") {
		header = append(slices.Clone(header), "_rc=0")
	}
	lines := make([]string, 0, len(header)+len(nextBody)+len(prevBody)+len(footer))
	lines = append(lines, header...)
	lines = append(lines, nextBody...)
	lines = append(lines, prevBody...)
	lines = append(lines, footer...)
	return strings.Join(lines, "\n") + "\n"
}

func footerHasNitroJournalGuard(footer []string) bool {
	for _, line := range footer {
		if isNitroJournalFooterLine(line) {
			return true
		}
	}
	return false
}

func footerUsesRC(footer []string) bool {
	for _, line := range footer {
		if strings.Contains(line, "$_rc") {
			return true
		}
	}
	return false
}

func isNitroJournalFooterLine(line string) bool {
	return strings.Contains(line, "if [ -f ") &&
		strings.Contains(line, nitroSlotsJournalName) &&
		strings.Contains(line, "rm -rf -- ")
}

func splitRootUndoScript(script string) (header, body, footer []string) {
	raw := strings.Split(strings.TrimRight(script, "\n"), "\n")
	start := 0
	for start < len(raw) && isRootUndoHeader(raw[start]) {
		header = append(header, raw[start])
		start++
	}
	end := len(raw)
	for end > start && isRootUndoFooter(raw[end-1]) {
		end--
	}
	body = raw[start:end]
	footer = raw[end:]
	return header, body, footer
}

func isRootUndoHeader(line string) bool {
	return line == "#!/bin/sh" ||
		strings.HasPrefix(line, "# Undoes the root step") ||
		line == "_rc=0"
}

func isRootUndoFooter(line string) bool {
	return strings.HasPrefix(line, "rm -rf -- ") ||
		isNitroJournalFooterLine(line) ||
		strings.HasPrefix(line, `if [ "$_rc" -eq 0 ]; then `) ||
		strings.HasPrefix(line, "rmdir ") ||
		line == "exit 0" ||
		line == `exit "$_rc"`
}

// DeleteRootSteps removes host's root-step record under s if present.
func (s *Store) DeleteRootSteps(hostName string) error {
	p := s.RootStepsPath(hostName)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot remove root-step record %s: %v", p, err),
			Hint: fmt.Sprintf("Remove %s and try again.", p),
			Code: "cleanup_failed",
		}
	}
	return nil
}

// DeleteRootSteps delegates to the default Store.
func DeleteRootSteps(hostName string) error { return DefaultStore().DeleteRootSteps(hostName) }

var safeUnixUserRE = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)

// RootUndoScript builds the POSIX shell undo script for rec, returning "" when
// rec contains no actionable undo steps.
func RootUndoScript(rec RootStepRecord) string {
	if s := strings.TrimSpace(rec.UndoScript); s != "" {
		if !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		return s
	}
	if p := strings.TrimSpace(rec.UndoPath); p != "" {
		return fmt.Sprintf("#!/bin/sh\nset -e\nsh %s\n", SingleQuotePOSIX(p))
	}
	if safeUnixUserRE.MatchString(rec.User) {
		p := fmt.Sprintf("/var/lib/%s/root-steps/%s/undo.sh", brand.Name, rec.User)
		return fmt.Sprintf("#!/bin/sh\nset -e\nsh %s\n", SingleQuotePOSIX(p))
	}
	return ""
}

// ScriptSHA256 returns the lowercase hex SHA-256 of script.
func ScriptSHA256(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

// SingleQuotePOSIX wraps s in POSIX single quotes, escaping each embedded
// single quote as '\” (isolation spec 14.4.4).
func SingleQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// WriteRootUndoScript writes script into dir/<brand>-root-undo-<host>.sh with
// mode 0600 and returns its path and SHA-256 hex digest.
func WriteRootUndoScript(dir, hostName, script string) (path, sum string, err error) {
	return writeRootScriptFile(dir, "root-undo", hostName, script)
}

// sanitizeHostFilename turns hostName into a safe single filename component.
func sanitizeHostFilename(hostName string) string {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, hostName)
	safe = strings.Trim(safe, ".")
	if safe == "" {
		return "host"
	}
	return safe
}

func writeRootScriptFile(dir, kind, hostName, script string) (path, sum string, err error) {
	safe := sanitizeHostFilename(hostName)
	path = filepath.Join(dir, fmt.Sprintf("%s-%s-%s.sh", brand.Name, kind, safe))
	if err := writePrivateAtomic(path, []byte(script)); err != nil {
		return "", "", err
	}
	return path, ScriptSHA256(script), nil
}

// RunRootScript executes script via /usr/bin/sudo /bin/sh -c '<script>' on h.
// For interactive SSH hosts it allocates a TTY (`ssh -t`) so sudo can prompt
// for a password directly without passing the password through the client
// (isolation spec 14.4.4).
func RunRootScript(ctx context.Context, h Host, t Transport, script string, interactive bool) error {
	remote := "/usr/bin/sudo /bin/sh -c " + SingleQuotePOSIX(script)
	if s, ok := t.(*SSH); ok && interactive && InputAllowed(ctx) {
		cmd, err := s.Command(ctx, remote, "-t")
		if err != nil {
			return err
		}
		st := StreamsFrom(ctx)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = st.In, st.Out, st.Err
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return &UserError{
				Msg:  fmt.Sprintf("the root undo step failed on %s: %s", h.Name, CleanLine(err.Error())),
				Hint: fmt.Sprintf("%s host rm %s --purge --root-step print", brand.Name, ShellQuote(h.Name)),
				Code: "root_step_failed",
			}
		}
		return nil
	}
	if _, err := t.Run(ctx, remote, nil); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &UserError{
			Msg:  fmt.Sprintf("the root undo step failed on %s: %s", h.Name, CleanLine(err.Error())),
			Hint: fmt.Sprintf("%s host rm %s --purge --root-step print", brand.Name, ShellQuote(h.Name)),
			Code: "root_step_failed",
		}
	}
	return nil
}

// AllowedAgentLoginFiles returns the sorted, deduplicated set of credential
// file paths declared in the agent table (agents.All) (all beginning with "~/").
func AllowedAgentLoginFiles() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range agents.All() {
		if a.Setup == nil {
			continue
		}
		for _, f := range a.Setup.LoginFiles {
			if rest, ok := strings.CutPrefix(f, "~/"); ok && strings.TrimSuffix(rest, "/") != "" && !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

// ValidateAgentLoginFiles checks that every path in files is a known agent
// login file from the agent table (agents.All), refusing anything outside that allowlist so a
// compromised host can never direct deletion of arbitrary files.
func ValidateAgentLoginFiles(files []string) ([]string, error) {
	allowed := map[string]bool{}
	for _, f := range AllowedAgentLoginFiles() {
		allowed[f] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range files {
		if !allowed[f] {
			return nil, fmt.Errorf("refused to delete unknown login file %q", f)
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out, nil
}

// ProbeAgentLoginFiles checks which allowlisted agent login files exist on t.
// Used when `host rm --purge` resumes after the helper has already been removed.
func ProbeAgentLoginFiles(ctx context.Context, t Transport) ([]string, error) {
	all := AllowedAgentLoginFiles()
	if len(all) == 0 {
		return nil, nil
	}
	var b strings.Builder
	for _, f := range all {
		rel := strings.TrimPrefix(f, "~/")
		if strings.HasSuffix(f, "/") {
			rel = strings.TrimSuffix(rel, "/")
			if rel == "" {
				continue
			}
			q := SingleQuotePOSIX(rel)
			fmt.Fprintf(&b, `[ ! -L "$HOME/"%s ] && [ -d "$HOME/"%s ] && printf '%%s\n' %s; `, q, q, SingleQuotePOSIX(f))
		} else {
			q := SingleQuotePOSIX(rel)
			fmt.Fprintf(&b, `[ ! -L "$HOME/"%s ] && [ -f "$HOME/"%s ] && printf '%%s\n' %s; `, q, q, SingleQuotePOSIX(f))
		}
	}
	b.WriteString("true")
	out, err := t.Run(ctx, b.String(), nil)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			found = append(found, line)
		}
	}
	return ValidateAgentLoginFiles(found)
}

// DeleteAgentLoginFiles removes the validated agent login files and allowlisted
// credential folders (trailing "/") from the host over t.
func DeleteAgentLoginFiles(ctx context.Context, t Transport, files []string) error {
	valid, err := ValidateAgentLoginFiles(files)
	if err != nil {
		return err
	}
	if len(valid) == 0 {
		return nil
	}
	var fileArgs, dirArgs []string
	for _, f := range valid {
		rel := strings.TrimPrefix(f, "~/")
		if strings.HasSuffix(f, "/") {
			rel = strings.TrimSuffix(rel, "/")
			if rel == "" {
				continue
			}
			dirArgs = append(dirArgs, `"$HOME/"`+SingleQuotePOSIX(rel))
		} else {
			fileArgs = append(fileArgs, `"$HOME/"`+SingleQuotePOSIX(rel))
		}
	}
	var parts []string
	if len(fileArgs) > 0 {
		parts = append(parts, "rm -f -- "+strings.Join(fileArgs, " "))
	}
	if len(dirArgs) > 0 {
		parts = append(parts, "rm -rf -- "+strings.Join(dirArgs, " "))
	}
	cmd := strings.Join(parts, " && ")
	if _, err := t.Run(ctx, cmd, nil); err != nil {
		return fmt.Errorf("delete agent login files: %w", err)
	}
	return nil
}
