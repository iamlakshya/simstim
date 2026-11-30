package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

const hostsLockWait = 10 * time.Second

// HostStateDir delegates to the default Store.
func HostStateDir(name string) string { return DefaultStore().HostStateDir(name) }

// RemovalRecordPath delegates to the default Store.
func RemovalRecordPath(name string) string { return DefaultStore().RemovalRecordPath(name) }

// RemovalRecord records completed parts of a `host rm` run so a retry after a
// failure knows what was already deleted (cli-spec 11.3, rule 10; isolation spec 14.12).
type RemovalRecord struct {
	Host            string    `json:"host"`
	Provider        string    `json:"provider,omitempty"`
	MachineID       string    `json:"machine_id,omitempty"`
	MachineCreated  string    `json:"machine_created,omitempty"`
	Destroyed       bool      `json:"destroyed,omitempty"`
	PurgeHostDone   bool      `json:"purge_host_done,omitempty"`
	PurgeRootDone   bool      `json:"purge_root_done,omitempty"`
	PurgeLoginsDone bool      `json:"purge_logins_done,omitempty"`
	PurgeLoginFiles []string  `json:"purge_login_files,omitempty"`
	PurgeRemoved    []string  `json:"purge_removed,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// LoadRemovalRecord reads a host's removal record under s. It returns
// (zero, false, nil) when no record exists.
func (s *Store) LoadRemovalRecord(name string) (RemovalRecord, bool, error) {
	p := s.RemovalRecordPath(name)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return RemovalRecord{}, false, nil
	}
	if err != nil {
		return RemovalRecord{}, false, fmt.Errorf("read %s: %w", p, err)
	}
	var rec RemovalRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return RemovalRecord{}, false, fmt.Errorf("read %s: %w", p, err)
	}
	return rec, true, nil
}

// SaveRemovalRecord writes a host's removal record atomically under s with mode 0600.
func (s *Store) SaveRemovalRecord(rec RemovalRecord) error {
	dir := s.HostStateDir(rec.Host)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return lockDirError(dir, err)
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = s.now().UTC()
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encode removal record: %w", err)
	}
	b = append(b, '\n')
	f, err := os.CreateTemp(dir, "removal.json.tmp-*")
	if err != nil {
		return fmt.Errorf("write removal record: %w", err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("write removal record: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("write removal record: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write removal record: %w", err)
	}
	if err := os.Rename(tmp, s.RemovalRecordPath(rec.Host)); err != nil {
		return fmt.Errorf("write removal record: %w", err)
	}
	cleanup = false
	return nil
}

// DeleteRemovalRecord removes a host's removal record under s if it exists. If
// removal fails, it returns a UserError naming the file path (cli-spec 11.3, rule 10).
func (s *Store) DeleteRemovalRecord(name string) error {
	p := s.RemovalRecordPath(name)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot delete removal record %s: %v", p, err),
			Hint: fmt.Sprintf("Remove %s and run the command again.", p),
			Code: "removal_record",
		}
	}
	return nil
}

// LockHost takes an exclusive non-blocking lock on name under s for op (such
// as "host rm" or "host set"). If another command holds the lock, it fails at
// once with host_busy (cli-spec 11.3, rule 13).
func (s *Store) LockHost(ctx context.Context, name, op string) (unlock func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, stoppedBefore("lock "+name, err)
	}
	dir := s.HostStateDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, lockDirError(dir, err)
	}
	path := filepath.Join(dir, "lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, lockDirError(path, err)
	}
	ok, err := tryLockFile(f, true)
	if err != nil {
		_ = f.Close()
		return nil, &UserError{
			Msg:  fmt.Sprintf("cannot lock %s: %v", path, err),
			Hint: "Keep the state folder on a local disk that supports file locks.",
			Code: "lock_failed",
		}
	}
	if !ok {
		holder := readLockHolder(f)
		_ = f.Close()
		msg := name + " is busy: another command changes it"
		if holder != "" {
			msg = fmt.Sprintf("%s is busy: %s changes it", name, holder)
		}
		return nil, &UserError{
			Msg:  msg,
			Hint: "Wait for the other command to finish, then try again.",
			Code: "host_busy",
		}
	}
	if err := ctx.Err(); err != nil {
		_ = unlockFile(f)
		_ = f.Close()
		return nil, stoppedBefore("lock "+name, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.WriteString(op + "\n")
	return func() {
		_ = f.Truncate(0)
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}

func readLockHolder(f *os.File) string {
	buf := make([]byte, 128)
	n, _ := f.ReadAt(buf, 0)
	return CleanLine(strings.TrimSpace(string(buf[:n])))
}

func lockDirError(target string, err error) error {
	cur := target
	for {
		fi, statErr := os.Stat(cur)
		if statErr == nil {
			if !fi.IsDir() {
				return &UserError{
					Msg:  fmt.Sprintf("cannot make lock %s: %s is a file", target, cur),
					Hint: fmt.Sprintf("Move or remove %s, then try again.", cur),
					Code: "lock_failed",
				}
			}
			return &UserError{
				Msg:  fmt.Sprintf("cannot make lock %s: %v", target, err),
				Hint: fmt.Sprintf("Make %s writable, then try again.", cur),
				Code: "lock_failed",
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return &UserError{
				Msg:  fmt.Sprintf("cannot make lock %s: %v", target, err),
				Hint: fmt.Sprintf("Make %s writable, then try again.", filepath.Dir(target)),
				Code: "lock_failed",
			}
		}
		cur = parent
	}
}

// lockHostsFile takes the short exclusive lock on hosts.toml so concurrent
// commands on different hosts never lose each other's writes.
func (s *Store) lockHostsFile(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, stoppedBefore("save the hosts", err)
	}
	dir := s.ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, lockDirError(dir, err)
	}
	path := s.HostsPath() + ".lock"
	unlock, err := lockPathContext(ctx, path, hostsLockWait, true)
	if err == nil {
		return unlock, nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, stoppedBefore("save the hosts", err)
	}
	if errors.Is(err, errLockBusy) {
		return nil, &UserError{
			Msg:  "another command is saving hosts.toml",
			Hint: "Wait for the other command to finish, then try again.",
			Code: "hosts_busy",
		}
	}
	return nil, lockDirError(path, err)
}

// HostsEqual reports whether two Host entries have the same fields, treating
// empty and nil slices or maps as equal.
func HostsEqual(a, b Host) bool {
	if len(a.Labels) == 0 {
		a.Labels = nil
	}
	if len(b.Labels) == 0 {
		b.Labels = nil
	}
	if len(a.Secrets) == 0 {
		a.Secrets = nil
	}
	if len(b.Secrets) == 0 {
		b.Secrets = nil
	}
	if a.Prepared != nil {
		cp := *a.Prepared
		cp.PreparedAt = cp.PreparedAt.UTC().Truncate(0)
		a.Prepared = &cp
	}
	if b.Prepared != nil {
		cp := *b.Prepared
		cp.PreparedAt = cp.PreparedAt.UTC().Truncate(0)
		b.Prepared = &cp
	}
	return reflect.DeepEqual(a, b)
}

// SaveHostIfUnchanged saves next under s only while the saved entry for
// next.Name still matches prev (or does not exist when prev is nil). Otherwise
// nothing is written and host_changed or host_exists is returned (cli-spec 11.3, rule 13).
func (s *Store) SaveHostIfUnchanged(ctx context.Context, prev *Host, next Host) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	unlock, err := s.lockHostsFile(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	hosts, err := s.LoadHosts()
	if err != nil {
		return err
	}
	idx := -1
	for i := range hosts {
		if hosts[i].Name == next.Name {
			idx = i
			break
		}
	}
	if prev == nil {
		if idx >= 0 {
			return &UserError{
				Msg:  "there is already a host called " + next.Name,
				Hint: brand.Name + " host show " + ShellQuote(next.Name),
				Code: "host_exists",
			}
		}
		return s.lockedSaveHosts(ctx, append(hosts, next))
	}
	if idx < 0 || !HostsEqual(*prev, hosts[idx]) {
		return &UserError{
			Msg:  next.Name + " changed while the command ran, so it was not saved",
			Hint: brand.Name + " host show " + ShellQuote(next.Name) + " (then run the command again)",
			Code: "host_changed",
		}
	}
	hosts[idx] = next
	return s.lockedSaveHosts(ctx, hosts)
}

// ForgetHostIfUnchanged removes prev from hosts.toml under s only while the
// saved entry still matches prev, removing its generated SSH config first, then
// cleans up all local state and helper files and reports every error.
func (s *Store) ForgetHostIfUnchanged(ctx context.Context, prev Host) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("forget "+prev.Name, err)
	}
	unlock, err := s.lockHostsFile(ctx)
	if err != nil {
		return err
	}
	hf, err := s.loadHostsFile()
	if err != nil {
		unlock()
		return err
	}
	hosts := hf.Hosts
	idx := -1
	for i := range hosts {
		if hosts[i].Name == prev.Name {
			idx = i
			break
		}
	}
	if idx < 0 || !HostsEqual(prev, hosts[idx]) {
		unlock()
		return &UserError{
			Msg:  prev.Name + " changed while the command ran, so it was not forgotten",
			Hint: brand.Name + " host show " + ShellQuote(prev.Name) + " (then run the command again)",
			Code: "host_changed",
		}
	}
	if err := s.RemoveWrapperConfig(prev); err != nil {
		unlock()
		return err
	}
	hf.Hosts = append(hf.Hosts[:idx], hf.Hosts[idx+1:]...)
	hf.Default = preservedDefaultHost(hf.Default, hf.Hosts)
	if err := s.lockedSaveHostsFile(ctx, hf); err != nil {
		unlock()
		return err
	}
	unlock()
	return s.cleanupForgottenHost(ctx, prev)
}

// CleanupError reports that a host was removed from hosts.toml, but cleaning
// up one or more of its local state or helper files failed.
type CleanupError struct {
	*UserError
}

// Unwrap exposes the underlying UserError for errors.As.
func (e *CleanupError) Unwrap() error { return e.UserError }

// IsCleanupError reports whether err is a post-save host cleanup failure.
func IsCleanupError(err error) bool {
	var ce *CleanupError
	return errors.As(err, &ce)
}

func (s *Store) findHostForForget(name string) (Host, error) {
	h, err := s.FindHost(name)
	if err != nil {
		var un *UnknownNameError
		if errors.As(err, &un) {
			un.Hint = brand.Name + " host ls"
		}
		return Host{}, err
	}
	return h, nil
}

// RemoveHost locks name for op under s, re-reads it from hosts.toml, removes
// that one host, and cleans up its local state and SSH helper files, reporting
// every error. It is the single removal path shared by `host rm` and the launcher.
func (s *Store) RemoveHost(ctx context.Context, name, op string) (Host, error) {
	if err := ctx.Err(); err != nil {
		return Host{}, stoppedBefore("forget "+name, err)
	}
	if _, err := s.findHostForForget(name); err != nil {
		return Host{}, err
	}
	unlock, err := s.LockHost(ctx, name, op)
	if err != nil {
		return Host{}, err
	}
	defer unlock()
	h, err := s.findHostForForget(name)
	if err != nil {
		return Host{}, err
	}
	if err := s.ForgetHostIfUnchanged(ctx, h); err != nil {
		return Host{}, err
	}
	return h, nil
}

// cleanupForgottenHost removes all local state and helper files left behind
// after h was removed from hosts.toml under s.
func (s *Store) cleanupForgottenHost(ctx context.Context, h Host) error {
	var errs []error
	for _, err := range []error{
		s.DeleteRemovalRecord(h.Name),
		s.DeleteBaseline(h.Name),
		s.DeleteRootSteps(h.Name),
		s.CleanupHostFiles(ctx, h),
	} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(errs))
	var hint, code string
	for _, err := range errs {
		appendCleanupErr(&msgs, &hint, &code, err)
	}
	if len(errs) > 1 || code == "" {
		code = "cleanup_failed"
	}
	if hint == "" {
		hint = fmt.Sprintf("Remove leftover files for %s and try again.", h.Name)
	}
	return &CleanupError{
		UserError: &UserError{
			Msg:  fmt.Sprintf("forgot %s, but cleanup failed: %s", h.Name, strings.Join(msgs, "; ")),
			Hint: hint,
			Code: code,
		},
	}
}

// LoadRemovalRecord delegates to the default Store.
func LoadRemovalRecord(name string) (RemovalRecord, bool, error) {
	return DefaultStore().LoadRemovalRecord(name)
}

// SaveRemovalRecord delegates to the default Store.
func SaveRemovalRecord(rec RemovalRecord) error { return DefaultStore().SaveRemovalRecord(rec) }

// DeleteRemovalRecord delegates to the default Store.
func DeleteRemovalRecord(name string) error { return DefaultStore().DeleteRemovalRecord(name) }

// LockHost delegates to the default Store.
func LockHost(ctx context.Context, name, op string) (func(), error) {
	return DefaultStore().LockHost(ctx, name, op)
}

// SaveHostIfUnchanged delegates to the default Store.
func SaveHostIfUnchanged(ctx context.Context, prev *Host, next Host) error {
	return DefaultStore().SaveHostIfUnchanged(ctx, prev, next)
}

// ForgetHostIfUnchanged delegates to the default Store.
func ForgetHostIfUnchanged(ctx context.Context, prev Host) error {
	return DefaultStore().ForgetHostIfUnchanged(ctx, prev)
}

// RemoveHost delegates to the default Store.
func RemoveHost(ctx context.Context, name, op string) (Host, error) {
	return DefaultStore().RemoveHost(ctx, name, op)
}

func appendCleanupErr(msgs *[]string, hint, code *string, err error) {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range j.Unwrap() {
			appendCleanupErr(msgs, hint, code, sub)
		}
		return
	}
	var ue *UserError
	if errors.As(err, &ue) {
		*msgs = append(*msgs, ue.Msg)
		if *hint == "" && ue.Hint != "" {
			*hint = ue.Hint
		}
		if *code == "" && ue.Code != "" {
			*code = ue.Code
		}
		return
	}
	*msgs = append(*msgs, err.Error())
}
