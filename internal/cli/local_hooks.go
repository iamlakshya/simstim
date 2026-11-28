package cli

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/client"
)

// localMirrorPlan holds the prepared workspace mirroring, path and settings
// configuration for a `<brand> <agent>` start (decision 0061, T0192).
type localMirrorPlan struct {
	// Cwd overrides the session working directory on the host when non-empty
	// (for example, mirroring the laptop's absolute folder path).
	Cwd string
	// DefaultName overrides the default session name when non-empty.
	DefaultName string
	// PrepareArgs mutates NewArgs before creating the session (such as setting
	// GuestHome, WorkspaceGuest, GuestCwd, SeedWorkspace or git identity).
	PrepareArgs func(a *client.NewArgs)
	// StartSession, when non-nil, starts the session in place of the default
	// startNewWithP114 path (for example client.StartMirroredSession in T0192).
	StartSession func(ctx context.Context, conn *client.Conn, h client.Host, a client.NewArgs) (*client.Session, error)
	// Prep holds optional copy-in and seed staging data uploaded before
	// starting the deferred session when StartSession is nil.
	Prep *preparedNewP114
	// Cleanup releases any temporary files created while preparing the mirror.
	Cleanup func()
}

func (p *localMirrorPlan) cleanup() {
	if p == nil {
		return
	}
	if p.Cleanup != nil {
		p.Cleanup()
	}
	if p.Prep != nil {
		p.Prep.cleanup()
	}
}

// localSyncHandle represents a live two-way folder sync session running while
// attached to `<brand> <agent> --sync` (decision 0061, T0193).
type localSyncHandle interface {
	Stop(ctx context.Context) error
}

// localAttachOutcome describes how an attach from `<brand> <agent>` ended so
// post-attach pull hooks (T0193) know whether the user detached or the agent
// exited.
type localAttachOutcome struct {
	Host        client.Host
	Session     client.Session
	LaptopDir   string
	Agent       agents.Agent
	SyncEnabled bool
	Detached    bool
	Ended       bool
	ExitCode    int
}

// localSessionHooks is the integration seam for T0192 (laptop folder
// mirroring, mirrored workspace/HOME paths, agent settings and git identity)
// and T0193 (pull-on-exit to <brand>/<name> and live --sync with Mutagen).
type localSessionHooks struct {
	// PrepareMirror prepares the laptop folder before starting a new session
	// for `<brand> <agent>`.
	// TODO(T0192): call client.PrepareMirrorFolder (git bundle+dirty or non-git
	// copy, mirrored workspace/HOME, agent settings and git identity) and set
	// plan.StartSession to call client.StartMirroredSession.
	PrepareMirror func(ctx context.Context, cmd *cobra.Command, h client.Host, settings client.Settings, agent agents.Agent, laptopDir string) (*localMirrorPlan, error)

	// PrepareResume populates resume arguments before waking or resuming an
	// existing mapped session for `<brand> <agent>`.
	// TODO(T0192): call client.PrepareMirrorRefresh so every resume refreshes
	// agent settings and git identity in the session.
	PrepareResume func(ctx context.Context, cmd *cobra.Command, h client.Host, agent agents.Agent, laptopDir string, args *client.ResumeArgs) error

	// StartSync starts live two-way sync between laptopDir and the session
	// workspace while attached when --sync is passed.
	// TODO(T0193): start Mutagen sync over SSH and return a handle whose Stop
	// flushes and tears down the sync cleanly on detach or exit.
	StartSync func(ctx context.Context, cmd *cobra.Command, h client.Host, s client.Session, laptopDir string) (localSyncHandle, error)

	// PostAttach runs after detach or agent exit.
	// TODO(T0193): offer to pull commits to <brand>/<name> (y/N, or auto with
	// --pull) when --sync was not active.
	PostAttach func(ctx context.Context, cmd *cobra.Command, out localAttachOutcome) error
}

// activeLocalHooks holds the hooks used by `<brand> <agent>`. T0192, T0193 and
// unit tests can replace individual fields cleanly.
var activeLocalHooks = defaultLocalSessionHooks()

func defaultLocalSessionHooks() localSessionHooks {
	return localSessionHooks{
		PrepareMirror: defaultPrepareLocalMirror,
		PrepareResume: defaultPrepareLocalResume,
		StartSync:     defaultStartLocalSync,
		PostAttach:    defaultPostLocalAttach,
	}
}

// defaultPrepareLocalResume is a placeholder until T0192 refreshes agent
// settings and git identity on resume.
func defaultPrepareLocalResume(_ context.Context, _ *cobra.Command, _ client.Host, _ agents.Agent, _ string, _ *client.ResumeArgs) error {
	// TODO(T0192): populate ResumeArgs via client.PrepareMirrorRefresh.
	return nil
}

// defaultPrepareLocalMirror applies host and config sandbox defaults until
// T0192 wires laptop folder seeding, path mirroring, settings and git identity.
func defaultPrepareLocalMirror(_ context.Context, cmd *cobra.Command, h client.Host, settings client.Settings, _ agents.Agent, _ string) (*localMirrorPlan, error) {
	// TODO(T0192): replace with laptop folder mirror/seed, path mirroring,
	// HOME alignment, agent settings copy-in and git identity propagation.
	prep, err := prepareNewP114(cmd, h, settings, "~", false, newP114Opts{}) //nolint:contextcheck // prepareNewP114 reads cmd.Context()
	if err != nil {
		return nil, err
	}
	return &localMirrorPlan{
		Cwd:  "~",
		Prep: prep,
	}, nil
}

// defaultStartLocalSync is a placeholder until T0193 wires Mutagen live sync.
func defaultStartLocalSync(_ context.Context, cmd *cobra.Command, _ client.Host, _ client.Session, _ string) (localSyncHandle, error) {
	// TODO(T0193): start Mutagen two-way sync over SSH for --sync.
	note(cmd, "sync_unwired", "Live --sync is not enabled yet; continuing without live file sync.")
	return nil, nil
}

// defaultPostLocalAttach is a placeholder until T0193 wires pull-on-exit.
func defaultPostLocalAttach(_ context.Context, _ *cobra.Command, _ localAttachOutcome) error {
	// TODO(T0193): offer pull to <brand>/<name> on detach or exit.
	return nil
}
