package client

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// SaveHostLocked takes the per-host lock for h.Name under op, then adds h or
// replaces only the entry named h.Name in hosts.toml under the file lock.
// Nothing is written once ctx has ended.
func (s *Store) SaveHostLocked(ctx context.Context, h Host, op string) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	unlock, err := s.LockHost(ctx, h.Name, op)
	if err != nil {
		return err
	}
	defer unlock()
	return s.SaveHost(ctx, h)
}

// SaveHost adds h to the saved hosts, or replaces the host of the same
// name, through lockedSaveHosts: nothing once ctx has ended.
func (s *Store) SaveHost(ctx context.Context, h Host) error {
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
	for i := range hosts {
		if hosts[i].Name == h.Name {
			hosts[i] = h
			return s.lockedSaveHosts(ctx, hosts)
		}
	}
	return s.lockedSaveHosts(ctx, append(hosts, h))
}

// FindHost returns the saved host with the given name.
func (s *Store) FindHost(name string) (Host, error) {
	hosts, err := s.LoadHosts()
	if err != nil {
		return Host{}, err
	}
	return findHostIn(hosts, name)
}

// SaveHostLocked delegates to the default Store.
func SaveHostLocked(ctx context.Context, h Host, op string) error {
	return DefaultStore().SaveHostLocked(ctx, h, op)
}

// SaveHost delegates to the default Store.
func SaveHost(ctx context.Context, h Host) error { return DefaultStore().SaveHost(ctx, h) }

// FindHost delegates to the default Store.
func FindHost(name string) (Host, error) { return DefaultStore().FindHost(name) }

func findHostIn(hosts []Host, name string) (Host, error) {
	for _, h := range hosts {
		if h.Name == name {
			return h, nil
		}
	}
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	// A name that can name a host is safe to repeat in a command. Another
	// one, with a space, a ; or a leading dash, is not.
	hint := fmt.Sprintf("%s host add %s", brand.Name, name)
	if !ValidHostName(name) {
		hint = fmt.Sprintf("Name one of the hosts that %s host ls lists.", brand.Name)
	}
	return Host{}, &UnknownNameError{
		UserError: &UserError{Msg: fmt.Sprintf("no host named %q", name), Hint: hint, Code: "host_not_found", Kind: KindNotFound},
		Name:      name, Known: names,
	}
}

var hostNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidHostName reports whether n can name a host. "auto" and any name that
// starts with "-" are reserved and refused (isolation spec 14.10.1).
func ValidHostName(n string) bool {
	if strings.EqualFold(n, HostAuto) {
		return false
	}
	return hostNameRE.MatchString(n)
}
