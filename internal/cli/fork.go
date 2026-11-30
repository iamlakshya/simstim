package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

func forkCmd() *cobra.Command {
	var name string
	var count int
	var cpus int
	var memory string
	var detach, asJSON bool
	var secrets []string
	cmd := &cobra.Command{
		Use:   "fork <host>/<session>",
		Short: "Copy a walled session into one or more new sessions",
		Long: "Copies a walled session's files and agent state into one or more new independent sessions.\n" +
			"While a running sandbox is copied, its writes pause briefly (cgroup freeze on process and\n" +
			"gVisor walls, filesystem freeze on microvms) and resume once the copy finishes. Each child\n" +
			"gets a new ID, a fresh CA and sentinels, an empty screen, its own git branch prefix and a\n" +
			"forked agent conversation. Children inherit the source session's memory and CPU limits\n" +
			"unless --memory or --cpus is passed. Each child goes through host admission and fails with\n" +
			"no_room if it does not fit. Without --count, fork attaches unless --detach is passed.",
		Example: "  " + brand.Name + " fork my-vps/auth-fix\n" +
			"  " + brand.Name + " fork my-vps/auth-fix --name auth-alt --detach\n" +
			"  " + brand.Name + " fork my-vps/auth-fix --memory 1G --cpus 2 --detach\n" +
			"  " + brand.Name + " fork my-vps/auth-fix --count 3 --detach --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			countMode := cmd.Flags().Changed("count")
			if count < 1 {
				return &client.UserError{
					Msg:  fmt.Sprintf("--count: %d must be at least 1", count),
					Hint: "Pass a positive number of copies, such as --count 3.",
					Code: "bad_value",
					Kind: client.KindUsage,
				}
			}
			if strings.TrimSpace(name) != "" {
				if err := client.CheckSessionName(strings.TrimSpace(name)); err != nil {
					return err
				}
			}
			var memMax int64
			if cmd.Flags().Changed("memory") {
				n, err := client.ParseMemoryFlagNamed("--memory", memory)
				if err != nil {
					return err
				}
				memMax = n
			}
			cpusFlag, _, err := parseCPUsFlag(cmd, cpus)
			if err != nil {
				return err
			}
			if !countMode {
				if err := beforeAttach(cmd, asJSON, detach); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("secret") {
				var err error
				if secrets, err = parseNameList("--secret", secrets, false, "Pass one or more secret names from [secrets] in config.toml."); err != nil {
					return err
				}
			}
			return runFork(cmd, args[0], forkOpts{
				name:      strings.TrimSpace(name),
				count:     count,
				countMode: countMode,
				memoryMax: memMax,
				cpus:      cpusFlag,
				detach:    detach,
				asJSON:    asJSON,
				secrets:   secrets,
			})
		},
	}
	addName(cmd, &name, "a name (or base name with --count) for the forked session")
	addCount(cmd, &count, "start this many forked copies, named <name>-1 to <name>-<n>")
	addMemory(cmd, &memory, "", "cap each forked session's memory: auto, or a `size` such as 1G (default: the source's limit)")
	addCPUs(cmd, &cpus, 0, "cap each forked session's CPUs (default: the source's limit)")
	addDetach(cmd, &detach, "fork without attaching")
	addSecret(cmd, &secrets, "pass again a secret that the source session started with and that hosts.toml does not give its host (repeatable, or comma-separated)")
	addJSON(cmd, &asJSON)
	return cmd
}

type forkOpts struct {
	name      string
	count     int
	countMode bool
	memoryMax int64
	cpus      int
	detach    bool
	asJSON    bool
	secrets   []string
}

func runFork(cmd *cobra.Command, target string, o forkOpts) error {
	addr, err := resolveAddress(cmd, target, false)
	if err != nil {
		return err
	}
	var (
		h   client.Host
		res *client.ForkResult
	)
	err = addr.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
		h = f.host
		if !api.IsWalled(f.s.Wall) {
			return &client.UserError{
				Msg:  fmt.Sprintf("%s on %s runs with no sandbox wall, so it cannot be forked", shown(nameOf(*f.s)), shown(f.host.Name)),
				Hint: "Start a walled session (process, gvisor or microvm) to use fork.",
				Code: "fork_unwalled",
			}
		}
		values, serr := fetchForkSecrets(ctx, cmd, f, o.secrets)
		if serr != nil {
			return serr
		}
		defer clear(values)
		fctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		r, ferr := f.conn.Fork(fctx, client.ForkArgs{
			ID:        f.s.ID,
			Count:     o.count,
			Name:      o.name,
			Secrets:   values,
			MemoryMax: o.memoryMax,
			CPUs:      o.cpus,
		})
		if ferr != nil {
			return engine.EnrichStartFailedError(f.host.Name, ferr)
		}
		res = r
		for _, ch := range r.Children {
			if ch.Session != nil {
				client.RememberSession(f.host.Name, *ch.Session)
				fireCLILaptopHook(ctx, cmd, nil, client.HookInput{
					Event:   client.LaptopHookStart,
					Host:    f.host.Name,
					Session: client.HookSession(*ch.Session),
				})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return finishFork(cmd, h, res, o)
}

func fetchForkSecrets(ctx context.Context, cmd *cobra.Command, f found, passed []string) (map[string]api.Secret, error) {
	if len(f.s.Secrets) == 0 {
		return nil, nil
	}
	settings := client.LoadSettings()
	names, err := client.ResumeSecrets(f.host, *f.s, passed)
	if err != nil {
		var ue *client.UntrustedSecretError
		if errors.As(err, &ue) {
			if derr := client.CheckSecretsDefined(settings, ue.Secrets); derr != nil {
				return nil, derr
			}
			if gerr := ensureSecretGrant(ctx, cmd, settings, &f.host, ue.Secrets, f.conn); gerr != nil {
				return nil, gerr
			}
			names, err = client.ResumeSecrets(f.host, *f.s, passed)
		}
		if err != nil {
			return nil, err
		}
	}
	values, err := client.FetchSecrets(ctx, settings, names, secretTerminal(cmd))
	if err != nil {
		return nil, err
	}
	for _, k := range f.s.SSHKeys {
		val, ok := values[k]
		if !ok {
			continue
		}
		if err := client.ValidateSSHKeyMaterial(k, val); err != nil {
			clear(values)
			return nil, err
		}
	}
	return values, nil
}

func finishFork(cmd *cobra.Command, h client.Host, res *client.ForkResult, o forkOpts) error {
	var firstErr error
	var firstSession *client.Session
	for _, ch := range res.Children {
		if ch.Session != nil && firstSession == nil {
			firstSession = ch.Session
		}
		if ch.Error != nil && firstErr == nil {
			firstErr = forkItemUserError(h.Name, ch.Error)
		}
	}
	if firstSession == nil && firstErr != nil {
		return firstErr
	}
	if !o.countMode && !o.detach && firstSession != nil {
		return attach(cmd.Context(), h, firstSession.ID, firstSession.Name)
	}
	if o.asJSON {
		return printForkJSON(cmd, h, res, firstErr)
	}
	return printForkText(cmd, h, res, firstErr)
}

func printForkJSON(cmd *cobra.Command, h client.Host, res *client.ForkResult, firstErr error) error {
	children := make([]schema.SessionItem, 0, len(res.Children))
	failures := make([]schema.ForkFailure, 0)
	for i, ch := range res.Children {
		if ch.Error != nil {
			failures = append(failures, schema.ForkFailure{
				Index: i + 1,
				Name:  ch.Name,
				Error: reportErrorJSON(forkItemUserError(h.Name, ch.Error), cmd),
			})
			continue
		}
		if ch.Session != nil {
			children = append(children, mapSessionItem(h.Name, *ch.Session))
		}
	}
	if err := printJSONCmd(cmd, schema.ForkResult{
		V:        schema.Version,
		Host:     h.Name,
		Parent:   res.Source,
		Children: children,
		Failures: failures,
	}); err != nil {
		return err
	}
	if firstErr != nil {
		return silentError{code: exitCode(describe(firstErr, cmd).kind)}
	}
	return nil
}

func printForkText(cmd *cobra.Command, h client.Host, res *client.ForkResult, firstErr error) error {
	srcLabel := res.SourceName
	if srcLabel == "" {
		srcLabel = res.Source
	}
	for _, ch := range res.Children {
		if ch.Error != nil {
			r := describe(forkItemUserError(h.Name, ch.Error), cmd)
			errPrintf(cmd, "Failed %s on %s: %s.\n", shown(ch.Name), shown(h.Name), shown(r.msg))
			continue
		}
		if ch.Session != nil {
			say(cmd, "Forked %s/%s (%s, %s) from %s.\n",
				shown(h.Name), shown(ch.Session.ID), shown(ch.Session.Name), shown(ch.Session.Agent), shown(srcLabel))
		}
	}
	if firstErr != nil {
		r := describe(firstErr, cmd)
		if r.try != "" {
			errPrintf(cmd, "\nTry: %s\n", shown(r.try))
		}
		return silentError{code: exitCode(r.kind)}
	}
	return nil
}

func forkItemUserError(hostName string, e *client.ForkError) error {
	if e == nil {
		return nil
	}
	ue := &client.UserError{
		Msg:  client.CleanLine(e.Message),
		Hint: client.CleanLine(e.Hint),
		Code: e.Code,
		Kind: client.HostKind(e.Code),
		Data: e.Data,
	}
	return engine.EnrichStartFailedError(hostName, ue)
}
