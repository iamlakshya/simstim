package cli

import (
	"maps"
	"strconv"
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
