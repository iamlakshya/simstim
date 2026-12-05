package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

const (
	providerActionTimeout = 2 * time.Minute
	providerWaitDelay     = 2 * time.Second
	providerMaxStdout     = 1 << 20
	providerMaxStderr     = 64 << 10
	providerWakeTimeout   = 4 * time.Minute
	providerWakeInterval  = 5 * time.Second
)

// Provider lets a host be started and stopped by a script the user writes, so
// cloud VMs can sleep when idle without tying the tool to any provider.
//
// The script is called as `script <action>`, with a versioned JSON job on stdin
// (schema: provider_job):
//
//	{"v": 1, "action": "start", "host": {"name": "...", "ssh": "...", "labels": {...}}}
//
// Actions: start, stop, status. status prints {"state": "running"} or
// {"state": "stopped"}. A non-zero exit is an error; stderr is shown to the user.
type Provider struct {
	// Script names a program that starts, stops and reports on the host. It gets
	// the action as its argument and a JSON job on stdin (see
	// examples/providers).
	Script string `toml:"script"`
	// WakeOnAttach starts the host through the script when it does not answer
	// and you attach or start a session.
	WakeOnAttach bool `toml:"wake_on_attach,omitempty"`
	// Cost sets the wake cost class for `new auto`: "free" (local VM or host
	// with no per-hour charge) or "paid" (cloud VM, the default).
	Cost string `toml:"cost,omitempty"`
}

// ProviderStatus is the answer to the status action.
type ProviderStatus struct {
	State string `json:"state"`
}

// RunProvider runs one provider action for h.
func RunProvider(ctx context.Context, h Host, action string) ([]byte, error) {
	if h.Provider == nil || h.Provider.Script == "" {
		return nil, &UserError{
			Msg:  h.Name + " has no provider script",
			Hint: brand.Name + " host add " + ShellQuote(h.Name) + " --provider-script <path>",
			Code: "no_provider_script",
		}
	}
	job, err := json.Marshal(providerJob(h, action))
	if err != nil {
		return nil, fmt.Errorf("encode provider job: %w", err)
	}
	actCtx, cancel := context.WithTimeout(ctx, providerActionTimeout)
	defer cancel()
	cmd := exec.CommandContext(actCtx, storeFromContext(ctx).expand(h.Provider.Script), action)
	cmd.WaitDelay = providerWaitDelay
	cmd.Stdin = bytes.NewReader(job)
	cmd.Env = append(os.Environ(), brand.Env("HOST")+"="+h.Name, brand.Env("ACTION")+"="+action)
	var out, errb bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &out, max: providerMaxStdout + 1}
	cmd.Stderr = &limitedBuffer{buf: &errb, max: providerMaxStderr}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := CleanLine(strings.TrimSpace(errb.String()))
		if msg == "" {
			msg = CleanLine(err.Error())
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("the provider script could not %s %s: %s", action, h.Name, msg),
			Hint: "Run " + pathWord(h.Provider.Script) + " " + action + " by hand to see what fails.",
			Code: "provider_script",
		}
	}
	if out.Len() > providerMaxStdout {
		return nil, &UserError{
			Msg:  fmt.Sprintf("the provider script for %s wrote more than %d bytes on %s", h.Name, providerMaxStdout, action),
			Hint: "Run " + pathWord(h.Provider.Script) + " " + action + " by hand to see what it prints.",
			Code: "provider_script",
		}
	}
	return out.Bytes(), nil
}

func providerJob(h Host, action string) schema.ProviderJob {
	return schema.ProviderJob{
		V:      schema.Version,
		Action: action,
		Host: schema.ProviderJobHost{
			Name:   h.Name,
			SSH:    h.SSH,
			Labels: h.Labels,
		},
	}
}

// wake starts a stopped host through its provider, then waits until SSH works.
func wake(ctx context.Context, h Host) error {
	return wakeWithTiming(ctx, h, providerWakeTimeout, providerWakeInterval)
}

func wakeWithTiming(ctx context.Context, h Host, waitFor, pollInterval time.Duration) error {
	if _, err := RunProvider(ctx, h, "start"); err != nil {
		return err
	}
	store := explicitStoreFromContext(ctx)
	deadline := time.Now().Add(waitFor)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		s := &SSH{Host: h, Store: store}
		pctx, cancel := context.WithTimeout(ctx, min(20*time.Second, rem))
		_, err := s.Run(pctx, "true", nil)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rem = time.Until(deadline)
		if rem <= 0 {
			break
		}
		timer := time.NewTimer(min(pollInterval, rem))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s did not answer within %s of starting", h.Name, waitFor),
		Hint: "Run " + pathWord(h.Provider.Script) + " status by hand to check its state.",
		Code: "wake_timeout",
		Kind: KindTimeout,
	}
}
