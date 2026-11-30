package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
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
	PullMode    string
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
	PrepareMirror func(ctx context.Context, cmd *cobra.Command, h client.Host, settings client.Settings, agent agents.Agent, laptopDir string) (*localMirrorPlan, error)

	// PrepareResume populates resume arguments before waking or resuming an
	// existing mapped session for `<brand> <agent>`.
	PrepareResume func(ctx context.Context, cmd *cobra.Command, h client.Host, agent agents.Agent, laptopDir string, args *client.ResumeArgs) error

	// StartSync starts live two-way sync between laptopDir and the session
	// workspace while attached when --sync is passed.
	StartSync func(ctx context.Context, cmd *cobra.Command, h client.Host, s client.Session, laptopDir string) (localSyncHandle, error)

	// PostAttach runs after detach or agent exit to offer a reviewed pull to
	// <brand>/<name> when --sync was not active.
	PostAttach func(ctx context.Context, cmd *cobra.Command, out localAttachOutcome) error
}

// activeLocalHooks holds optional test-only overrides overlaid on top of the
// composition root's hooks. Zero by default; production hooks are constructed
// in the composition root (app.go) with no init() work (decision 0066).
var activeLocalHooks localSessionHooks

func mergeLocalHooks(base, override localSessionHooks) localSessionHooks {
	out := base
	if override.PrepareMirror != nil {
		out.PrepareMirror = override.PrepareMirror
	}
	if override.PrepareResume != nil {
		out.PrepareResume = override.PrepareResume
	}
	if override.StartSync != nil {
		out.StartSync = override.StartSync
	}
	if override.PostAttach != nil {
		out.PostAttach = override.PostAttach
	}
	return out
}

func (h localSessionHooks) toEngine(cmd *cobra.Command) engine.LocalHooks {
	var out engine.LocalHooks
	if h.PrepareMirror != nil {
		fn := h.PrepareMirror
		out.PrepareMirror = func(ctx context.Context, _ engine.Observer, host client.Host, settings client.Settings, agent agents.Agent, laptopDir string) (*engine.MirrorPlan, error) {
			plan, err := fn(ctx, cmd, host, settings, agent, laptopDir)
			if err != nil || plan == nil {
				return nil, err
			}
			return &engine.MirrorPlan{
				Cwd:          plan.Cwd,
				DefaultName:  plan.DefaultName,
				PrepareArgs:  plan.PrepareArgs,
				StartSession: plan.StartSession,
				Cleanup:      plan.cleanup,
			}, nil
		}
	}
	if h.PrepareResume != nil {
		fn := h.PrepareResume
		out.PrepareResume = func(ctx context.Context, _ engine.Observer, host client.Host, agent agents.Agent, laptopDir string, args *client.ResumeArgs) error {
			return fn(ctx, cmd, host, agent, laptopDir, args)
		}
	}
	if h.StartSync != nil {
		fn := h.StartSync
		out.StartSync = func(ctx context.Context, _ engine.Observer, host client.Host, s client.Session, laptopDir string) (engine.SyncHandle, error) {
			return fn(ctx, cmd, host, s, laptopDir)
		}
	}
	if h.PostAttach != nil {
		fn := h.PostAttach
		out.PostAttach = func(ctx context.Context, _ engine.Observer, outcome engine.AttachOutcome) error {
			return fn(ctx, cmd, localAttachOutcome(outcome))
		}
	}
	return out
}

func defaultLocalSessionHooks() localSessionHooks {
	return localSessionHooks{
		PrepareMirror: defaultPrepareLocalMirror,
		PrepareResume: defaultPrepareLocalResume,
		StartSync:     defaultStartLocalSync,
		PostAttach:    defaultPostLocalAttach,
	}
}

// defaultPrepareLocalResume refreshes the laptop's non-secret agent settings
// and git identity before resuming a mapped session for `<brand> <agent>`.
func defaultPrepareLocalResume(ctx context.Context, _ *cobra.Command, _ client.Host, agent agents.Agent, laptopDir string, args *client.ResumeArgs) error {
	if args == nil {
		return nil
	}
	ref, err := client.PrepareMirrorRefresh(ctx, laptopDir, agent.Kind)
	if err != nil {
		return err
	}
	args.RefreshMirror = true
	args.HomeFiles = ref.HomeFiles
	args.HomeCleanDirs = ref.HomeCleanDirs
	args.GitUserName = ref.GitUserName
	args.GitUserEmail = ref.GitUserEmail
	return nil
}

// defaultPrepareLocalMirror applies host and config sandbox defaults and, for
// walled sessions, mirrors the laptop folder, absolute paths, non-secret agent
// settings and git identity into the sandbox (decision 0061).
func defaultPrepareLocalMirror(_ context.Context, cmd *cobra.Command, h client.Host, settings client.Settings, agent agents.Agent, laptopDir string) (*localMirrorPlan, error) {
	prep, err := prepareNewP114(cmd, h, settings, "~", false, newP114Opts{}) //nolint:contextcheck // prepareNewP114 reads cmd.Context()
	if err != nil {
		return nil, err
	}
	return &localMirrorPlan{
		Cwd:  "~",
		Prep: prep,
		StartSession: func(startCtx context.Context, conn *client.Conn, host client.Host, a client.NewArgs) (*client.Session, error) {
			if a.Continue && !supportsMirrorWall(a.Wall) {
				return nil, &client.UserError{
					Msg:  "--continue needs a walled session so paths match your laptop",
					Hint: fmt.Sprintf("Run without --wall %s, such as %s run --continue %s.", a.Wall, brand.Name, agent.Kind),
					Code: "continue_wall",
					Kind: client.KindRefused,
				}
			}
			if !supportsMirrorWall(a.Wall) {
				return startNewWithP114(cmd, conn, host, a, prep) //nolint:contextcheck // startNewWithP114 reads cmd.Context()
			}
			applyPreparedP114Sizing(&a, prep)
			scanSecrets := apiSecretsToStrings(a.Secrets)
			defer clear(scanSecrets)
			errOut := ioOf(cmd).ErrOut
			pm, err := client.PrepareMirrorFolderWithOptions(startCtx, laptopDir, agent.Kind, settings, host, client.MirrorOptions{
				Continue: a.Continue,
				Secrets:  scanSecrets,
			}, func(ev client.SeedProgress) {
				switch ev.Kind {
				case client.SeedProgressUntracked:
					if len(ev.Files) > 0 {
						fmt.Fprintf(errOut, "Sending %d untracked file(s) from %s.\n", len(ev.Files), ev.Repo)
					}
				case client.SeedProgressLeftOnLaptop:
					if len(ev.Files) > 0 {
						fmt.Fprintf(errOut, "Left on this laptop: %s\n", strings.Join(ev.Files, ", "))
					}
				}
			})
			if err != nil {
				return nil, err
			}
			defer pm.Cleanup()
			if pm.Conversations != nil {
				if err := confirmAndNoteCarriedConversation(cmd, host.Name, pm.Conversations); err != nil {
					return nil, err
				}
			}
			if prep != nil && len(prep.copyItems) > 0 {
				pm.CopyItems = prep.copyItems
				pm.CopyInMax = prep.copyMax
			}
			return client.StartMirroredSessionWith(startCtx, conn, host, a, pm, func(_ context.Context, args client.NewArgs) (*client.Session, error) {
				return startSession(cmd, conn, host, args) //nolint:contextcheck // startSession reads cmd.Context()
			})
		},
	}, nil
}

func supportsMirrorWall(level string) bool {
	switch level {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	default:
		return false
	}
}

func applyPreparedP114Sizing(a *client.NewArgs, prep *preparedNewP114) {
	if a == nil || prep == nil {
		return
	}
	a.CPUs = prep.cpus
	a.DiskMax = prep.diskMax
	a.Checkpoints = cloneIntPtr(prep.checkpoints)
	a.IdleStop = prep.idleStop
	a.Env = prep.env
	if prep.memMax != 0 {
		a.MemoryMax = prep.memMax
	}
	if prep.maxRun > 0 {
		secs := int64(prep.maxRun / time.Second)
		if secs < 1 {
			secs = 1
		}
		a.MaxRunSeconds = secs
	}
}

// defaultStartLocalSync starts pinned Mutagen live two-way sync over ssh-proxy
// when `<brand> <agent> --sync` attaches (decision 0061).
func defaultStartLocalSync(ctx context.Context, cmd *cobra.Command, h client.Host, s client.Session, laptopDir string) (localSyncHandle, error) {
	return startLocalMutagenSync(ctx, cmd, h, s, laptopDir)
}

// defaultPostLocalAttach offers a reviewed pull of commits and uncommitted work
// into `<brand>/<name>` on detach or exit when `--sync` was not active.
func defaultPostLocalAttach(ctx context.Context, cmd *cobra.Command, out localAttachOutcome) error {
	return offerPullOnDetach(ctx, cmd, out)
}
