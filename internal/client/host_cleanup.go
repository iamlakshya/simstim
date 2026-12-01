package client

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/iamlakshya/simstim/internal/brand"
)

// RemoveWrapperConfig removes the generated SSH config for h under s.
func (s *Store) RemoveWrapperConfig(h Host) error {
	p := s.WrapperConfigPath(h)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot remove generated SSH config %s: %v", p, err),
			Hint: fmt.Sprintf("Remove %s and try again.", p),
			Code: "cleanup_failed",
		}
	}
	return nil
}

// RemoveWrapperConfig delegates to the default Store.
func RemoveWrapperConfig(h Host) error { return DefaultStore().RemoveWrapperConfig(h) }

// CleanupHostFiles stops the host's shared SSH connection and removes its
// private known_hosts pin and generated SSH config under s, running every step
// and reporting every error.
func (s *Store) CleanupHostFiles(ctx context.Context, h Host) error {
	if h.SSH != "" {
		(&SSH{Host: h, Store: s}).ExitMaster(ctx)
	}
	var errs []error
	if err := s.RemovePin(ctx, h.Name); err != nil {
		errs = append(errs, err)
	}
	if err := s.RemoveWrapperConfig(h); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// CleanupHostFiles delegates to the default Store.
func CleanupHostFiles(ctx context.Context, h Host) error {
	return DefaultStore().CleanupHostFiles(ctx, h)
}

// ForgetHost removes a host from hosts.toml under s, stops its shared
// connection, and removes its pinned host key, generated SSH config and removal
// record. It runs once the host's machine is gone, so it goes on after a cancel
// of ctx: a host saved with no machine would be left.
func (s *Store) ForgetHost(ctx context.Context, name string) error {
	bg := context.WithoutCancel(ctx)
	unlock, err := s.lockHostsFile(bg)
	if err != nil {
		return err
	}
	hosts, err := s.LoadHosts()
	if err != nil {
		unlock()
		return err
	}
	out := hosts[:0]
	var gone *Host
	for _, h := range hosts {
		if h.Name == name {
			c := h
			gone = &c
			continue
		}
		out = append(out, h)
	}
	if gone == nil {
		unlock()
		return &UserError{Msg: fmt.Sprintf("no host named %q", name), Hint: brand.Name + " host ls", Code: "host_not_found", Kind: KindNotFound}
	}
	if err := s.RemoveWrapperConfig(*gone); err != nil {
		unlock()
		return err
	}
	if err := s.lockedSaveHosts(context.WithoutCancel(ctx), out); err != nil {
		unlock()
		return err
	}
	unlock()
	return s.cleanupForgottenHost(bg, *gone)
}

// ForgetHost delegates to the default Store.
func ForgetHost(ctx context.Context, name string) error { return DefaultStore().ForgetHost(ctx, name) }
