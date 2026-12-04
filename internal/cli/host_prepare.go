package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/schema"
)

type hostAddOpts struct {
	hostKey          string
	requestedFloor   string
	imagesMode       string
	rootStepMode     string
	nitroSlots       int
	separateAccounts bool
	noSandbox        bool
	installYes       bool
	skipAgents       bool
	lockHeld         bool
	asJSON           bool
	outcome          *hostAddOutcome
	commandName      string
}

type prepareOutcome struct {
	attempted      bool
	floor          string
	level          string
	arch           string
	memForSessions int64
	bootFailed     bool
	rootStep       string
	rootStepScript string
}

func prepareOutcomeFromEngine(p engine.AddHostPrepareResult) prepareOutcome {
	return prepareOutcome{
		attempted:      p.Attempted,
		floor:          p.Floor,
		level:          p.Level,
		arch:           p.Arch,
		memForSessions: p.MemForSessions,
		bootFailed:     p.BootFailed,
		rootStep:       p.RootStep,
		rootStepScript: p.RootStepScript,
	}
}

func validateHostAddFlags(floor, imagesMode, rootStepMode string, noSandbox, separateAccounts bool, nitroSlots int, nitroSlotsSet bool) (outFloor, outImages, outRootStep string, err error) {
	return engine.ValidateAddHostFlags(floor, imagesMode, rootStepMode, noSandbox, separateAccounts, nitroSlots, nitroSlotsSet)
}

var (
	hostAddInitTimeout = 60 * time.Second
	hostAddRPCTimeout  = 30 * time.Second
	prepareSandboxBoot = func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
		return conn.Prepare(ctx, a)
	}
)

func hostAddObserver(w io.Writer, pr *prompter, consent func(q string) (bool, error), log *onboard.Log) engine.Observer {
	return hostAddObserverWithJSON(w, nil, pr, consent, log)
}

func hostAddObserverWithJSON(w, jsonErrOut io.Writer, pr *prompter, consent func(q string) (bool, error), log *onboard.Log) engine.Observer {
	step := func(format string, a ...any) { fmt.Fprintf(w, "  "+format+"\n", a...) }
	return engine.FuncObserver{
		OnStep: func(s engine.Step) {
			if jsonErrOut != nil && (s.State == engine.StepWarn || s.ID == "host.helper.mismatch") && s.Message != "" {
				writeJSONWarningLine(jsonErrOut, s.ID, s.Message)
			}
			renderHostAddStep(w, step, log, s)
		},
		OnAsk: func(ctx context.Context, q engine.Question) (engine.Answer, error) {
			switch q.Prompt.ID {
			case engine.PromptIDInstallHelper:
				if consent != nil {
					ok, err := consent(q.Text)
					return engine.Answer{Confirmed: ok}, err
				}
			case engine.PromptIDAddRootStep:
				hostName, _ := q.Detail["host"].(string)
				choice, err := askAddRootStepChoice(ctx, pr, hostName)
				return engine.Answer{Text: choice}, err
			case engine.PromptIDAddRootStepConfirm:
				ok, err := pr.typedName(ctx, q.Text, q.Target)
				return engine.Answer{Confirmed: ok}, err
			}
			if pr != nil {
				return pr.observer().Ask(ctx, q)
			}
			return (engine.NopObserver{}).Ask(ctx, q)
		},
	}
}

func renderHostAddStep(w io.Writer, step func(string, ...any), log *onboard.Log, s engine.Step) {
	switch s.ID {
	case "host.connect":
		fmt.Fprintf(w, "%s\n", s.Message)
	case "host.pin", "host.probe", "host.helper.already", "host.doctor":
		step("✓ %s", s.Message)
	case "host.helper.mismatch":
		step("✕ %s", s.Message)
	case "host.helper.explain":
		hostName, _ := s.Detail["host"].(string)
		ver, _ := s.Detail["version"].(string)
		sizeBytes, _ := s.Detail["size_bytes"].(int)
		fmt.Fprintf(w, "\n%s needs a small helper on the host to keep sessions alive.\n", brand.DisplayName)
		fmt.Fprintf(w, "    What   %s %s, %.1f MB, SHA-256 checked\n", brand.HostBinary, ver, float64(sizeBytes)/1e6)
		fmt.Fprintf(w, "    Where  ~/.local/share/%s/bin/%s/\n", brand.Name, ver)
		fmt.Fprintf(w, "    Also   keep sessions running after you log out, and install this\n")
		fmt.Fprintf(w, "           terminal's terminfo\n")
		fmt.Fprintf(w, "  Nothing listens on the network. To remove everything later, run `%s host rm %s --purge`.\n\n", brand.Name, client.ShellQuote(hostName))
	case "host.helper.install":
		hostName, _ := s.Detail["host"].(string)
		step("✓ %s", s.Message)
		log.Add("installed the helper on %s", hostName)
	case "host.setup":
		steps, _ := s.Detail["steps"].([]api.Check)
		for _, st := range steps {
			mark := "✓"
			if !st.OK {
				mark = "✕"
			}
			step("%s %s: %s", mark, st.Name, st.Detail)
			if !st.OK && st.Fix != "" {
				step("  Try: %s", st.Fix)
			}
		}
	case "host.sandbox.probe":
		hostName, _ := s.Detail["host"].(string)
		probe, _ := s.Detail["probe"].(api.CapProbe)
		floor, _ := s.Detail["floor"].(string)
		fmt.Fprintln(w)
		printSandboxesBlock(w, w, hostName, probe, floor)
	case "host.runtime.progress":
		fmt.Fprintln(w, s.Message)
	case "host.runtime":
		hostName, _ := s.Detail["host"].(string)
		if n, _ := s.Detail["installed"].(int); n > 0 {
			log.Add("installed runtime files on %s", hostName)
		}
	case "host.root_step.plan":
		hostName, _ := s.Detail["host"].(string)
		plan, _ := s.Detail["plan"].(client.RootStepPlan)
		printAddRootStepPlan(w, hostName, plan)
	case "host.root_step.skip":
		fmt.Fprintf(w, "  %s\n", s.Message)
	case "host.root_step.print":
		path, _ := s.Detail["path"].(string)
		sha, _ := s.Detail["sha256"].(string)
		fmt.Fprintf(w, "\nThe root step needs the machine's owner. It is in %s (SHA-256 %s).\n", path, shortSHA(sha))
		fmt.Fprintf(w, "  Ask them to run: sudo sh %s\n", client.ShellQuote(path))
	case "host.root_step.run":
		hostName, _ := s.Detail["host"].(string)
		sha, _ := s.Detail["sha256"].(string)
		fmt.Fprintf(w, "  Running root step on %s (SHA-256 %s)…\n", hostName, shortSHA(sha))
	case "host.root_step.applied":
		hostName, _ := s.Detail["host"].(string)
		plan, _ := s.Detail["plan"].(client.RootStepPlan)
		log.Add("applied root step on %s", hostName)
		for i, st := range plan.Steps {
			fmt.Fprintf(w, "  ✓ %d/%d %s\n", i+1, len(plan.Steps), st.ID)
		}
		if plan.NeedsReboot {
			fmt.Fprintf(w, "  Access starts after the next reboot of %s.\n", hostName)
		}
	case "host.test_boot":
		level, _ := s.Detail["level"].(string)
		if s.State == engine.StepFailed {
			perr, _ := s.Detail["err"].(error)
			r := describe(perr, nil)
			fmt.Fprintf(w, "  ✕ %s test sandbox failed: %s\n", level, r.msg)
			if r.try != "" {
				fmt.Fprintf(w, "    Try: %s\n", r.try)
			}
			return
		}
		bootMS, _ := s.Detail["boot_ms"].(int64)
		fmt.Fprintf(w, "  ✓ %s walls ready: a test sandbox booted in %s and was deleted\n",
			level, formatBootDuration(bootMS))
	case "host.save":
		hostName, _ := s.Detail["host"].(string)
		log.Add("saved the host %s", hostName)
	default:
		if s.State == engine.StepWarn && s.Message != "" {
			step("! %s", shown(s.Message))
		}
	}
}

func writeJSONWarningLine(w io.Writer, code, msg string) {
	line, _ := json.Marshal(schema.WarningLine{
		V:       jsonVersion,
		Warning: schema.Warning{Code: code, Message: shownNote(msg)},
	})
	fmt.Fprintf(w, "%s\n", jsonSafe(line))
}

func formatBootDuration(ms int64) string {
	if ms < 1000 {
		if ms <= 0 {
			return "<1ms"
		}
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func printHostAddReadySummary(w io.Writer, h client.Host, out prepareOutcome) {
	if out.bootFailed {
		fmt.Fprintf(w, "\n%s is saved without a wall floor yet. Check `%s host doctor %s`, or run `%s`.\n",
			h.Name, brand.Name, client.ShellQuote(h.Name), brand.Name)
		return
	}
	hostArg := shellWord(h.Name)
	if out.attempted && out.floor != "" {
		room := out.memForSessions / (4 << 30)
		if room > 0 {
			unit := "sandboxes"
			if room == 1 {
				unit = "sandbox"
			}
			fmt.Fprintf(w, "\n%s is ready. Floor: %s, room for %d %s of 4 GiB. Start a session with `%s run --host %s claude`, or run `%s`.\n",
				h.Name, out.floor, room, unit, brand.Name, hostArg, brand.Name)
			return
		}
		fmt.Fprintf(w, "\n%s is ready. Floor: %s. Start a session with `%s run --host %s claude`, or run `%s`.\n",
			h.Name, out.floor, brand.Name, hostArg, brand.Name)
		return
	}
	fmt.Fprintf(w, "\n%s is ready. Start a session with `%s run --host %s claude`, or run `%s`.\n",
		h.Name, brand.Name, hostArg, brand.Name)
}
