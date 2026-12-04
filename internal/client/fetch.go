package client

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/version"
)

// EnsureHelpers makes the host helpers available to a client built without
// them (go install): it fetches the bundle of the client's own release once,
// checks its signature and checksum, and caches it. A client that embeds its
// helpers does nothing here.
func EnsureHelpers(ctx context.Context) error {
	st := storeFromContext(ctx)
	hb := st.HostBinaries()
	cacheDir := st.CacheDir()
	if hb.LoadCached(ctx, version.Version, cacheDir) {
		return nil
	}
	base := st.ReleaseURL()
	if base == "" {
		return &UserError{
			Msg:  "this build has no host helpers, and no release to fetch them from",
			Hint: "Install a release (see the install guide), or build from source with `just build`.",
			Code: "no_helper",
		}
	}
	if err := hb.Fetch(ctx, version.Version, base, cacheDir); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		return &UserError{
			Msg:  "could not fetch the host helpers for " + version.Version + ": " + err.Error(),
			Hint: "Check your network, or install a release with the installer.",
			Code: "fetch_failed",
		}
	}
	return nil
}

// ReleaseURL is where this client's release files are under s: the environment
// variable <NAME>_RELEASES_URL (for a mirror), or the GitHub release of the
// client's version, from its module path. It is empty for a development build.
func (s *Store) ReleaseURL() string {
	if v := s.Getenv(brand.Env("RELEASES_URL")); v != "" {
		return v
	}
	mod := version.Module()
	if !strings.HasPrefix(mod, "github.com/") || version.Version == "" || strings.Contains(version.Version, "dev") {
		return ""
	}
	return fmt.Sprintf("https://%s/releases/download/v%s", mod, version.Version)
}

// ReleaseURL delegates to the default Store.
func ReleaseURL() string { return DefaultStore().ReleaseURL() }

// HelperVersionContext names the folder the helper is installed into on hosts
// for s, loading verified cached helpers from s.CacheDir() when this build
// does not embed them.
func (s *Store) HelperVersionContext(ctx context.Context) string {
	st := s.orDefault()
	hb := st.HostBinaries()
	if !hb.Embedded() {
		hb.LoadCached(ctx, version.Version, st.CacheDir())
	}
	return formatHelperVersion(hb.Version())
}

// HelperVersion names the folder the helper is installed into on hosts for s.
// It changes with every build of the helpers, so running sessions keep their
// own binary while new sessions use the new one, and loads verified cached
// helpers from s.CacheDir() when this build does not embed them.
func (s *Store) HelperVersion() string {
	st := s.orDefault()
	hb := st.HostBinaries()
	if !hb.Embedded() {
		hb.LoadCachedFromDir(version.Version, st.CacheDir())
	}
	return formatHelperVersion(hb.Version())
}

func formatHelperVersion(h string) string {
	if h == "" {
		return version.Version
	}
	v := strings.NewReplacer("/", "-", "+", "-").Replace(version.Version)
	return v + "-" + h[:8]
}

// HelperVersion delegates to the default Store.
func HelperVersion() string { return DefaultStore().HelperVersion() }
