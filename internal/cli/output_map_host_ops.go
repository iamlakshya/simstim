package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// hostAddOutcome captures the structured results of `host add` and
// `host create` for --json output.
type hostAddOutcome struct {
	host          client.Host
	hostKey       string
	hostKeySource string
	helperOutcome string
	osName        string
	arch          string
	steps         []api.Check
	agents        []api.AgentCheck
	prep          prepareOutcome
}

func pinSourceName(s client.PinSource) string {
	switch s {
	case client.PinFromKnownHosts:
		return "known_hosts"
	case client.PinFromFlag:
		return "flag"
	case client.PinOnFirstUse:
		return "first_use"
	case client.PinExisting:
		return "existing"
	default:
		return ""
	}
}

func mapHostAddResult(o hostAddOutcome, local bool, idleStop string) schema.HostAddResult {
	h := o.host
	return schema.HostAddResult{
		V:              schema.Version,
		Host:           h.Name,
		Target:         h.Target(),
		SSH:            h.SSH,
		SSHConfig:      h.SSHConfig,
		Trusted:        h.Trusted,
		Local:          local,
		HostKey:        o.hostKey,
		HostKeySource:  o.hostKeySource,
		Helper:         client.HelperVersion(),
		HelperOutcome:  o.helperOutcome,
		OS:             o.osName,
		Arch:           firstNonEmpty(o.arch, o.prep.arch),
		WallFloor:      h.WallFloor,
		BootFailed:     o.prep.bootFailed,
		RootStep:       o.prep.rootStep,
		RootStepScript: o.prep.rootStepScript,
		IdleStop:       idleStop,
		Labels:         cloneStringMap(h.Labels),
		Provider:       mapHostProvider(h.Provider),
		Machine:        mapHostMachine(h.Machine),
		Prepared:       mapHostPrepared(h.Prepared),
		Steps:          mapChecks(o.steps),
		Agents:         mapAgentChecks(o.agents),
	}
}

func mapHostCreateResult(o hostAddOutcome, idleStop string, elapsed time.Duration) schema.HostCreateResult {
	h := o.host
	var machine schema.HostMachine
	if m := mapHostMachine(h.Machine); m != nil {
		machine = *m
	}
	return schema.HostCreateResult{
		V:              schema.Version,
		Host:           h.Name,
		Provider:       machine.Provider,
		ID:             machine.ID,
		Trusted:        h.Trusted,
		Helper:         client.HelperVersion(),
		HelperOutcome:  o.helperOutcome,
		OS:             o.osName,
		Arch:           firstNonEmpty(o.arch, o.prep.arch),
		WallFloor:      h.WallFloor,
		BootFailed:     o.prep.bootFailed,
		RootStep:       o.prep.rootStep,
		RootStepScript: o.prep.rootStepScript,
		IdleStop:       idleStop,
		DurationMS:     elapsed.Milliseconds(),
		Machine:        machine,
		Prepared:       mapHostPrepared(h.Prepared),
		Steps:          mapChecks(o.steps),
		Agents:         mapAgentChecks(o.agents),
	}
}

func mapHostSetResult(h client.Host, items []hostSetting, oldFloor, oldIdle string, oldTrusted bool, oldLabels map[string]string, drain *api.DrainResult) schema.HostSetResult {
	changes := make([]schema.HostSetChange, 0, len(items))
	curFloor := oldFloor
	curIdle := oldIdle
	curTrusted := oldTrusted
	curLabels := maps.Clone(oldLabels)
	for _, s := range items {
		switch {
		case s.key == "floor":
			changes = append(changes, schema.HostSetChange{Key: s.key, Old: curFloor, New: s.val})
			curFloor = s.val
		case s.key == "idle":
			changes = append(changes, schema.HostSetChange{Key: s.key, Old: curIdle, New: s.val})
			curIdle = s.val
		case s.key == "trusted":
			changes = append(changes, schema.HostSetChange{Key: s.key, Old: strconv.FormatBool(curTrusted), New: s.val})
			curTrusted = s.val == "true"
		case s.key == "drain":
			changes = append(changes, schema.HostSetChange{Key: s.key, New: s.val})
		case s.labelKey != "":
			oldVal, existed := curLabels[s.labelKey]
			if s.val == "" {
				ch := schema.HostSetChange{Key: s.key, Removed: true}
				if existed {
					ch.Old = oldVal
				}
				changes = append(changes, ch)
				delete(curLabels, s.labelKey)
			} else {
				ch := schema.HostSetChange{Key: s.key, New: s.val}
				if existed {
					ch.Old = oldVal
				}
				changes = append(changes, ch)
				if curLabels == nil {
					curLabels = map[string]string{}
				}
				curLabels[s.labelKey] = s.val
			}
		}
	}
	var idleStop string
	if h.Machine != nil {
		idleStop = h.Machine.IdleStop
	}
	return schema.HostSetResult{
		V:         schema.Version,
		Host:      h.Name,
		Changes:   changes,
		Trusted:   h.Trusted,
		WallFloor: h.WallFloor,
		IdleStop:  idleStop,
		Drain:     mapDrainState(drain),
		Labels:    cloneStringMap(h.Labels),
	}
}

func mapHostAlertsTestResult(hostName, event string, res []client.AlertResult) schema.HostAlertsTestResult {
	if event == "" {
		event = "test"
	}
	deliveries := make([]schema.AlertTestDelivery, len(res))
	failed := 0
	for i, r := range res {
		if !r.OK {
			failed++
		}
		deliveries[i] = schema.AlertTestDelivery{
			Type:   r.Type,
			Target: r.Target,
			OK:     r.OK,
			Error:  r.Error,
			MS:     r.MS,
		}
	}
	return schema.HostAlertsTestResult{
		V:       schema.Version,
		Host:    hostName,
		Event:   event,
		OK:      failed == 0,
		Failed:  failed,
		Results: deliveries,
	}
}

func setRmMachineMeta(res *schema.HostRmResult, h client.Host) {
	if res == nil || h.Machine == nil {
		return
	}
	res.Provider = h.Machine.Provider
	res.MachineID = h.Machine.ID
}

func recordRmForgot(res *schema.HostRmResult, h client.Host, rotate []string) {
	if res == nil {
		return
	}
	res.V = schema.Version
	res.Host = h.Name
	res.Action = "forgot"
	res.Forgot = true
	res.MachineKept = h.Machine != nil
	setRmMachineMeta(res, h)
	res.RotateSecrets = slices.Clone(rotate)
}

func recordRmDestroyed(res *schema.HostRmResult, h client.Host, alreadyGone bool, rotate []string) {
	if res == nil {
		return
	}
	res.V = schema.Version
	res.Host = h.Name
	if res.Purged {
		res.Action = "purged_and_destroyed"
	} else {
		res.Action = "destroyed"
	}
	res.Forgot = true
	res.Destroyed = !alreadyGone
	res.AlreadyGone = alreadyGone
	setRmMachineMeta(res, h)
	res.RotateSecrets = slices.Clone(rotate)
}

func recordRmPurgeFinish(res *schema.HostRmResult, h client.Host, rotate []string) {
	if res == nil {
		return
	}
	res.V = schema.Version
	res.Host = h.Name
	res.Action = "purged"
	res.Forgot = true
	res.Purged = true
	res.MachineKept = h.Machine != nil
	setRmMachineMeta(res, h)
	res.RotateSecrets = slices.Clone(rotate)
}

func printPurgeReport(w io.Writer, hostName string, res api.PurgeResult) {
	if len(res.RemovedSessions) > 0 {
		fmt.Fprintf(w, "Stopped and removed %s on %s: %s.\n",
			purgePlural(len(res.RemovedSessions), "session", "sessions"),
			hostName, strings.Join(res.RemovedSessions, ", "))
	}
	if len(res.Removed) > 0 {
		clean := make([]string, len(res.Removed))
		for i, item := range res.Removed {
			clean[i] = api.CleanText(item, 200)
		}
		fmt.Fprintf(w, "Removed on %s: %s.\n", hostName, strings.Join(clean, ", "))
	}
	for _, item := range res.Kept {
		fmt.Fprintf(w, "Could not remove on %s: %s.\n", hostName, api.CleanText(item, 200))
	}
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "Note on %s: %s.\n", hostName, api.CleanText(warn, 200))
	}
	fmt.Fprintln(w, "Wipe is best effort: deleted files can stay on SSDs and copy-on-write file systems.")
}

func purgeBaselineCheck(ctx context.Context, w io.Writer, h client.Host, getTransport func() (client.Transport, error), res *schema.HostRmResult) {
	before, ok, err := client.LoadBaseline(h.Name)
	if err != nil || !ok {
		return
	}
	t, err := getTransport()
	if err != nil {
		if res != nil {
			res.BaselineError = err.Error()
		}
		fmt.Fprintf(w, "Could not check home changes on %s: %v.\n", h.Name, err)
		return
	}
	bctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	after, err := client.CaptureBaseline(bctx, t)
	if err != nil {
		if res != nil {
			res.BaselineError = err.Error()
		}
		fmt.Fprintf(w, "Could not check home changes on %s: %v.\n", h.Name, err)
		return
	}
	changed := client.DiffBaseline(before, after, nil)
	if len(changed) > 0 {
		if res != nil {
			res.BaselineChanged = slices.Clone(changed)
		}
		fmt.Fprintf(w, "Changed since you added %s: %s.\n", h.Name, strings.Join(changed, ", "))
		return
	}
	fmt.Fprintf(w, "No unexplained changes in startup files, systemd user units or crontab since you added %s.\n", h.Name)
}
