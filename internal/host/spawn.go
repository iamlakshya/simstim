package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// SpawnSocketRequest is the payload sent by the host helper to a running
// supervisor's session socket on the "spawn" op (isolation spec 6.11, 10.4).
type SpawnSocketRequest struct {
	Manifest  Manifest `json:"manifest"`
	SecretEnv []string `json:"secret_env,omitempty"`
	Notes     []string `json:"notes,omitempty"`
	Ephemeral bool     `json:"ephemeral,omitempty"`
}

// sandboxRootID returns the primary session ID for m's sandbox.
func sandboxRootID(m *Manifest) string {
	if m != nil && m.SandboxOf != "" {
		return m.SandboxOf
	}
	if m != nil {
		return m.ID
	}
	return ""
}

// sandboxChildren returns all persisted child session manifests belonging to
// primaryID, sorted oldest-first.
func sandboxChildren(primaryID string) []*Manifest {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		return nil
	}
	var out []*Manifest
	for _, e := range entries {
		if !e.IsDir() || e.Name() == primaryID {
			continue
		}
		m, err := LoadManifest(e.Name())
		if err != nil || m.SandboxOf != primaryID {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// SpawnInSandbox starts a new session inside an existing running walled
// session's sandbox without restarting it (isolation spec 6.11).
func SpawnInSandbox(a NewArgs) (*SessionInfo, error) {
	if err := CheckCaller(); err != nil {
		return nil, err
	}
	if err := checkDrain(false); err != nil {
		return nil, err
	}
	if err := checkNewArgs(a); err != nil {
		return nil, err
	}
	primaryID, err := resolveSandboxPrimaryID(a.In)
	if err != nil {
		return nil, err
	}
	unlockPrimary, err := lockSession(primaryID)
	if err != nil {
		return nil, err
	}
	defer unlockPrimary()
	primary, err := loadRunningSandboxPrimary(a.In)
	if err != nil {
		return nil, err
	}
	if isWalled(primary) {
		if err := checkDrain(true); err != nil {
			return nil, err
		}
	}
	secrets, err := checkSecrets(a.Secrets)
	if err != nil {
		return nil, err
	}
	argv, kind, agent, known, hooks, sessionUUID, inline, err := mapJoinedAgentArgv(primary, a)
	if err != nil {
		return nil, err
	}
	boundSecrets, exposedSecrets, sshKeys, secretEnv, err := classifyJoinedSandboxSecrets(primary, a, agent, known, secrets)
	if err != nil {
		return nil, err
	}
	defer clear(secretEnv)

	id := unusedID()
	name := strings.TrimSpace(a.Name)
	if name == "" {
		name = defaultChildName(primary.Name, primary.ID, kind)
	}
	childEnv, term := buildChildEnv(a, agent, inline, isWallNone(primary))

	now := time.Now().UTC()
	var wallCopy *WallRecord
	if primary.Wall != nil {
		wc := *primary.Wall
		if isWalled(primary) {
			wc.BoundSecrets = boundSecrets
			wc.ExposedSecrets = exposedSecrets
			wc.SSHKeys = sshKeys
		}
		wallCopy = &wc
	}
	cm := &Manifest{
		Schema:      1,
		ID:          id,
		Name:        name,
		SandboxOf:   primary.ID,
		Task:        strings.TrimSpace(a.Task),
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       AgentInfo{Kind: kind, Argv: argv},
		Cwd:         primary.Cwd,
		Env:         childEnv,
		Term:        TermInfo{Term: term, Cols: a.Cols, Rows: a.Rows},
		Limits:      primary.Limits,
		Run:         Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:      Status{State: StateStarting, Since: now},
		Restart:     Restart{Policy: "resume", MaxAttempts: 3},
		Wall:        wallCopy,
		Secrets:     secrets,
	}
	fillAgentManifest(cm, a.Argv, argv, agent, known, inline, hooks, sessionUUID)

	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		return nil, err
	}
	if err := cm.Save(); err != nil {
		return nil, err
	}

	raw, err := HolderRequest(primary.ID, api.OpSpawn, SpawnSocketRequest{
		Manifest:  *cm,
		SecretEnv: secretEnv,
	}, 20*time.Second)
	if err != nil {
		_ = removeSessionDir(paths.SessionDir(id))
		return nil, err
	}
	var updated Manifest
	if json.Unmarshal(raw, &updated) == nil && updated.ID == id {
		cm = &updated
	}
	info := infoFrom(cm, true)
	return &info, nil
}

func resolveSandboxPrimaryID(inID string) (string, error) {
	if !validID(inID) {
		return "", UserError("not_found", "no session "+inID, "List sessions with ls.")
	}
	target, err := LoadManifest(inID)
	if err != nil {
		return "", UserError("not_found", "no session "+inID, "List sessions with ls.")
	}
	return sandboxRootID(target), nil
}

func loadRunningSandboxPrimary(inID string) (*Manifest, error) {
	if !validID(inID) {
		return nil, UserError("not_found", "no session "+inID, "List sessions with ls.")
	}
	target, err := LoadManifest(inID)
	if err != nil {
		return nil, UserError("not_found", "no session "+inID, "List sessions with ls.")
	}
	primaryID := sandboxRootID(target)
	primary := target
	if primaryID != target.ID {
		primary, err = LoadManifest(primaryID)
		if err != nil {
			return nil, UserError("not_found", "primary sandbox session "+primaryID+" is gone", "List sessions with ls.")
		}
	}
	if !usesSupervisor(primary) {
		return nil, UserError("not_walled", primary.Name+" has no sandbox wall", "Use new <host> --dir to start another session in the same folder.")
	}
	live, role := socketPeerRole(primaryID)
	if !live {
		return nil, UserError("sandbox_stopped", "sandbox "+primary.Name+" is stopped", "Wake it first with resume, then try again.")
	}
	if role != "supervisor" {
		return nil, UserError("not_walled", primary.Name+" has no supervisor", "Use new <host> --dir to start another session in the same folder.")
	}
	return primary, nil
}

func socketPeerRole(id string) (live bool, role string) {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := d.DialContext(context.Background(), "unix", paths.Socket(id))
	if err != nil {
		return false, ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	w := proto.NewWriter(conn)
	r := bufio.NewReader(conn)
	if w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge"}) != nil {
		return true, ""
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return true, ""
	}
	var h proto.Hello
	if json.Unmarshal(f.Payload, &h) != nil {
		return true, ""
	}
	return true, h.Role
}

func buildChildEnv(a NewArgs, agent agents.Agent, inline, wallNone bool) ([]string, string) {
	term := a.Term
	if !HasTerminfo(term) {
		term = "xterm-256color"
	}
	colorterm := a.ColorTerm
	if colorterm == "" {
		colorterm = "truecolor"
	}
	childEnv := []string{
		"TERM=" + term,
		"COLORTERM=" + colorterm,
	}
	if a.TermProgram != "" {
		childEnv = append(childEnv, "TERM_PROGRAM="+a.TermProgram)
	}
	if a.TermProgramVersion != "" {
		childEnv = append(childEnv, "TERM_PROGRAM_VERSION="+a.TermProgramVersion)
	}
	if inline {
		for k, v := range agent.Inline.Env {
			if v != "" {
				childEnv = append(childEnv, k+"="+v)
			}
		}
	}
	if !wallNone {
		for k, v := range agent.ProxyEnv {
			if v != "" {
				childEnv = append(childEnv, k+"="+v)
			}
		}
	}
	return childEnv, term
}

func encodeSecretEnv(secrets map[string]api.Secret) []string {
	if len(secrets) == 0 {
		return nil
	}
	out := make([]string, 0, len(secrets))
	for k, v := range secrets {
		out = append(out, k+"="+string(v))
	}
	return out
}

func defaultChildName(primaryName, primaryID, kind string) string {
	used := map[string]bool{primaryName: true}
	for _, c := range sandboxChildren(primaryID) {
		used[c.Name] = true
	}
	suffix := kind
	if ag, ok := agents.Find(kind); ok {
		suffix = ag.ChildNameSuffix()
	} else if suffix == "" {
		suffix = "run"
	}
	base := primaryName + "-" + suffix
	if !used[base] {
		return base
	}
	for n := 2; n < 1000; n++ {
		cand := base + strconv.Itoa(n)
		if !used[cand] {
			return cand
		}
	}
	return base + "-" + NewID()[:4]
}

// stopSandbox stops a walled sandbox (whether called on its primary or any
// child session), marks every session in the sandbox stopped, and returns
// StopResult with Sessions listing every stopped session (spec 6.11).
// When keepMemory is true (microvm only, DX 17), it asks the supervisor to
// pause the VM and save its memory snapshot to disk before stopping.
func stopSandbox(requestedID string, m *Manifest, keepMemory bool) (*StopResult, error) {
	primaryID := sandboxRootID(m)
	primary := m
	if primaryID != requestedID {
		var err error
		primary, err = LoadManifest(primaryID)
		if err != nil {
			primary = m
			primaryID = requestedID
		}
	}
	children := sandboxChildren(primaryID)
	if keepMemory {
		return stopSandboxKeepMemory(requestedID, primaryID, primary, children)
	}

	running := alive(primaryID)
	if !running && primary.Status.State == StateStopped {
		if primary.Run.Unit != "" {
			stopUnit(primary.Run.Unit)
			primary.Run.Unit = ""
			_ = primary.Save()
		}
		discarded, derr := discardSavedMemoryIfPresent(primaryID, primary, children)
		if derr != nil {
			return nil, derr
		}
		all, reqInfo := collectSandboxStopSessions(requestedID, primary, children)
		return &StopResult{Session: reqInfo, AlreadyStopped: !discarded, MemoryDiscarded: discarded, Sessions: all}, nil
	}

	if running && isWallNone(primary) {
		runStopHook(primary)
	}
	stoppedBySup := stopWalledHolder(primaryID, primary)
	if err := RemoveMemorySnapshot(primaryID); err != nil {
		return nil, fmt.Errorf("remove saved memory snapshot for session %s: %w", primaryID, err)
	}
	all, reqInfo, err := finalizeStoppedSandbox(requestedID, primaryID, primary, children, false, "stopped by request")
	if err != nil {
		return nil, err
	}
	if !stoppedBySup {
		RecordWatchEvent(api.WatchEvent{
			Event:   api.EventSandboxStopped,
			Session: primaryID,
			Name:    all[0].Name,
			Agent:   all[0].Agent,
			State:   StateStopped,
			Reason:  "stop",
		})
	}
	return &StopResult{Session: reqInfo, Sessions: all}, nil
}

// deleteSandboxChildren removes all child session directories belonging to
// primaryID (after the primary supervisor has already been stopped) and returns
// the SessionInfo summaries of deleted children along with any removal error.
func deleteSandboxChildren(primaryID string) ([]SessionInfo, error) {
	children := sandboxChildren(primaryID)
	out := make([]SessionInfo, 0, len(children))
	var errs []error
	for _, c := range children {
		_ = os.Remove(paths.Socket(c.ID))
		if err := removeSessionDir(paths.SessionDir(c.ID)); err != nil {
			errs = append(errs, fmt.Errorf("remove child session %s: %w", c.ID, err))
			continue
		}
		out = append(out, infoFrom(c, false))
		recordSessionRemoved(c.ID, c)
	}
	return out, errors.Join(errs...)
}
