package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// The user's answers to proposed network grants from a repository's
// .<name>/sandbox.toml, kept by host and repository in grant-trust.json
// under StateDir(). Each record is bound to the exact SHA-256 of the file:
// any change to the file asks again (isolation spec 8.1 and 8.5).

// GrantQuestion asks whether proposed network grants from a repository's
// .<name>/sandbox.toml may apply to sessions in that repository.
type GrantQuestion = api.GrantQuestion

// GrantRecord holds a remembered hash-bound answer set for one repository.
type GrantRecord = api.GrantRecord

const grantTrustVersion = 1

type grantTrustFile struct {
	Version int                                   `json:"version,omitempty"`
	Hosts   map[string]map[string]grantTrustEntry `json:"hosts"`
}

type grantTrustEntry struct {
	SHA256  string          `json:"sha256"`
	Answers map[string]bool `json:"answers"`
	At      time.Time       `json:"at,omitzero"`
}

// GrantAnswers holds the user's remembered answers to repository file grant
// proposals on one host.
type GrantAnswers struct {
	// Records maps repository main folder path -> remembered hash and answers.
	Records map[string]GrantRecord
	// Warning is set when grant-trust.json could not be read, locked or parsed.
	Warning *UserError
}

// Apply copies the remembered grant records for this host into a.GrantTrust.
func (g GrantAnswers) Apply(a *NewArgs) {
	if len(g.Records) == 0 {
		return
	}
	out := make(map[string]GrantRecord, len(g.Records))
	for repo, rec := range g.Records {
		out[repo] = GrantRecord{
			Hash:    rec.Hash,
			Answers: maps.Clone(rec.Answers),
		}
	}
	a.GrantTrust = out
}

// GrantPast describes whether the user has previously answered for a different
// version of a repository's sandbox file.
type GrantPast int

const (
	// GrantNotAnswered means no previous answer exists for this repository.
	GrantNotAnswered GrantPast = iota
	// GrantChanged means the user answered for an earlier SHA-256 of the file.
	GrantChanged
)

// Past reports whether the user previously answered for another version of q's
// repository file.
func (g GrantAnswers) Past(q GrantQuestion) GrantPast {
	rec, ok := g.Records[q.Repo]
	if ok && rec.Hash != "" && rec.Hash != q.Hash {
		return GrantChanged
	}
	return GrantNotAnswered
}

// Answered returns g updated with the user's answers to q for the retry loop.
func (g GrantAnswers) Answered(q GrantQuestion, answers map[string]bool) GrantAnswers {
	out := GrantAnswers{Records: make(map[string]GrantRecord, len(g.Records)+1)}
	for repo, rec := range g.Records {
		out.Records[repo] = GrantRecord{Hash: rec.Hash, Answers: maps.Clone(rec.Answers)}
	}
	out.Records[q.Repo] = GrantRecord{Hash: q.Hash, Answers: maps.Clone(answers)}
	return out
}

// AnswerGrants returns a updated with the user's hash-bound answers to q
// (NewArgs.GrantHash and NewArgs.GrantAnswers, spec 8.5 and 10.6).
func AnswerGrants(a NewArgs, q GrantQuestion, answers map[string]bool) NewArgs {
	cloned := maps.Clone(answers)
	a.GrantHash = q.Hash
	a.GrantAnswers = cloned
	if a.GrantTrust != nil {
		gt := make(map[string]GrantRecord, len(a.GrantTrust)+1)
		for repo, rec := range a.GrantTrust {
			gt[repo] = GrantRecord{Hash: rec.Hash, Answers: maps.Clone(rec.Answers)}
		}
		gt[q.Repo] = GrantRecord{Hash: q.Hash, Answers: maps.Clone(cloned)}
		a.GrantTrust = gt
	}
	return a
}

// ShortGrantHash returns the short display prefix of a repository file SHA-256.
func ShortGrantHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

var (
	grantTrustMu     sync.Mutex
	grantTrustWait   = clipWait
	renameGrantTrust = os.Rename
)

func (s *Store) grantTrustPath() string { return filepath.Join(s.StateDir(), "grant-trust.json") }

// LoadGrantAnswers reads grant-trust.json for host. On read, lock or parse
// errors it fails closed with no answers and a warning.
func LoadGrantAnswers(host string) GrantAnswers {
	return DefaultStore().LoadGrantAnswers(host)
}

// LoadGrantAnswers reads grant-trust.json for host under s.
func (s *Store) LoadGrantAnswers(host string) GrantAnswers {
	st := s.orDefault()
	deadline := time.Now().Add(grantTrustWait)
	if err := lockProcessMutexContext(context.Background(), &grantTrustMu, deadline); err != nil {
		return GrantAnswers{Warning: st.grantTrustLockError("no repository grant is trusted this time", err)}
	}
	defer grantTrustMu.Unlock()
	if _, err := os.Stat(st.StateDir()); errors.Is(err, fs.ErrNotExist) {
		return GrantAnswers{}
	}
	remaining := max(time.Until(deadline), 0)
	unlock, err := lockPath(st.grantTrustPath()+".lock", remaining, true)
	if err != nil {
		return GrantAnswers{Warning: st.grantTrustLockError("no repository grant is trusted this time", err)}
	}
	defer unlock()
	f, warn, _, _ := st.loadGrantTrustContext(context.Background())
	out := GrantAnswers{Warning: warn}
	if len(f.Hosts[host]) > 0 {
		out.Records = make(map[string]GrantRecord, len(f.Hosts[host]))
		for repo, e := range f.Hosts[host] {
			if e.SHA256 == "" || len(e.Answers) == 0 {
				continue
			}
			out.Records[repo] = GrantRecord{
				Hash:    e.SHA256,
				Answers: maps.Clone(e.Answers),
			}
		}
	}
	return out
}

// RememberGrants keeps the user's hash-bound answers for a repository's
// .<name>/sandbox.toml on host.
func RememberGrants(host, repo, hash string, answers map[string]bool) (warn *UserError, err error) {
	return DefaultStore().RememberGrantsContext(context.Background(), host, repo, hash, answers)
}

// RememberGrants keeps the user's hash-bound answers for a repository's
// .<name>/sandbox.toml on host under s.
func (s *Store) RememberGrants(host, repo, hash string, answers map[string]bool) (warn *UserError, err error) {
	return s.RememberGrantsContext(context.Background(), host, repo, hash, answers)
}

// RememberGrantsContext keeps hash-bound answers under the process and file
// locks, stopping before commit if ctx is cancelled.
func RememberGrantsContext(ctx context.Context, host, repo, hash string, answers map[string]bool) (warn *UserError, err error) {
	return storeFromContext(ctx).RememberGrantsContext(ctx, host, repo, hash, answers)
}

// RememberGrantsContext keeps hash-bound repository grant answers under s.
func (s *Store) RememberGrantsContext(ctx context.Context, host, repo, hash string, answers map[string]bool) (warn *UserError, err error) {
	if err := ctx.Err(); err != nil {
		return nil, grantTrustStopped(err)
	}
	st := s.orDefault()
	deadline := time.Now().Add(grantTrustWait)
	if err := lockProcessMutexContext(ctx, &grantTrustMu, deadline); err != nil {
		return nil, st.grantTrustWaitError(err)
	}
	defer grantTrustMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, grantTrustStopped(err)
	}
	if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
		return nil, fmt.Errorf("make %s: %w", st.StateDir(), err)
	}
	remaining := max(time.Until(deadline), 0)
	unlock, err := lockPathContext(ctx, st.grantTrustPath()+".lock", remaining, true)
	if err != nil {
		return nil, st.grantTrustWaitError(err)
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return nil, grantTrustStopped(err)
	}
	f, warn, stuck, err := st.loadGrantTrustContext(ctx)
	if err != nil {
		return warn, grantTrustStopped(err)
	}
	if stuck {
		return nil, warn
	}
	return warn, st.saveGrantAnswerContext(ctx, f, host, repo, hash, answers)
}

func (s *Store) loadGrantTrustContext(ctx context.Context) (f grantTrustFile, warn *UserError, stuck bool, stopped error) {
	if err := ctx.Err(); err != nil {
		return f, nil, false, err
	}
	b, err := readBoundedRegularFile(s.grantTrustPath(), maxTrustFileBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return f, s.unreadableGrantTrustFile(err), true, nil
	}
	if err == nil && json.Unmarshal(b, &f) != nil {
		f = grantTrustFile{}
		warn, stuck, stopped = s.badGrantTrustFileContext(ctx)
		if stopped != nil {
			return f, warn, stuck, stopped
		}
	}
	if f.Hosts == nil {
		f.Hosts = map[string]map[string]grantTrustEntry{}
	}
	f.Version = grantTrustVersion
	return f, warn, stuck, nil
}

func (s *Store) saveGrantAnswerContext(ctx context.Context, f grantTrustFile, host, repo, hash string, answers map[string]bool) error {
	if err := ctx.Err(); err != nil {
		return grantTrustStopped(err)
	}
	if f.Hosts[host] == nil {
		f.Hosts[host] = map[string]grantTrustEntry{}
	}
	f.Hosts[host][repo] = grantTrustEntry{
		SHA256:  hash,
		Answers: maps.Clone(answers),
		At:      s.now().UTC().Truncate(time.Second),
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("save the grant answers: %w", err)
	}
	b = append(b, '\n')
	if int64(len(b)) > maxTrustFileBytes {
		return &UserError{
			Msg:  fmt.Sprintf("grant-trust.json would exceed the %s size limit", FormatByteSize(maxTrustFileBytes)),
			Hint: "Remove unused host or repository entries from " + s.grantTrustPath() + " and try again.",
			Code: "grant_trust_file",
		}
	}
	return writeTrustFileContext(ctx, s.grantTrustPath(), ".grant-trust-*.tmp", b, grantTrustStopped)
}

func (s *Store) unreadableGrantTrustFile(err error) *UserError {
	return &UserError{
		Msg:  "could not read grant-trust.json: " + err.Error() + ". Each repository grant asks again, and no answer is kept.",
		Hint: "Check that you can read " + s.grantTrustPath() + ", then try again.",
		Code: "grant_trust_file",
	}
}

func (s *Store) badGrantTrustFileContext(ctx context.Context) (warn *UserError, stuck bool, stopped error) {
	bad, moveErr, stopErr := rotateCorruptFileContext(ctx, s.grantTrustPath(), renameGrantTrust)
	if stopErr != nil {
		return nil, false, stopErr
	}
	if moveErr != nil {
		return s.stuckGrantTrustFile(moveErr), true, nil
	}
	return &UserError{
		Msg:  "could not read grant-trust.json, so each repository grant asks again. The old file is now " + filepath.Base(bad) + ".",
		Hint: "Compare the two files, then delete " + bad + ".",
		Code: "grant_trust_file",
	}, false, nil
}

func (s *Store) stuckGrantTrustFile(err error) *UserError {
	return &UserError{
		Msg:  "could not read grant-trust.json, and could not move it aside: " + err.Error() + ". Each repository grant asks again, and no answer is kept.",
		Hint: "Fix or delete " + s.grantTrustPath() + ".",
		Code: "grant_trust_file",
	}
}

func (s *Store) grantTrustLockError(what string, err error) *UserError {
	hint := "Check that you can write to " + s.StateDir() + ", then try again."
	if errors.Is(err, errLockBusy) {
		hint = "Another client is reading or saving repository grant answers. Wait a moment, then try again."
	}
	return &UserError{
		Msg:  "could not lock grant-trust.json, so " + what + ": " + err.Error(),
		Hint: hint,
		Code: "grant_trust_lock",
	}
}

func (s *Store) grantTrustWaitError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return grantTrustStopped(err)
	}
	return s.grantTrustLockError("the answer is not kept", err)
}

func grantTrustStopped(err error) error {
	ue := &UserError{
		Msg:  "cancelled before the repository grant answer was kept",
		Hint: "Run the command again.",
		Code: "cancelled",
		Kind: KindCancelled,
	}
	if errors.Is(err, context.DeadlineExceeded) {
		ue = &UserError{
			Msg:  "timed out before the repository grant answer was kept",
			Hint: "Run the command again.",
			Code: "timeout",
		}
	}
	return &StoppedError{UserError: ue, Err: err}
}
