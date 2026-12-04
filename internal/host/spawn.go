package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// SpawnSocketRequest is the payload sent by the host helper to a running
// supervisor's session socket on the "spawn" op (isolation spec 6.11, 10.4).
type SpawnSocketRequest struct {
	Manifest  Manifest `json:"manifest"`
	SecretEnv []string `json:"secret_env,omitempty"`
	Notes     []string `json:"notes,omitempty"`
	Ephemeral bool     `json:"ephemeral,omitempty"`
}

// SpawnRetainedData is encoded in proto.Error.Data when the supervisor's spawn
// rollback could not confirm that the guest child stopped and therefore
// retained tracking ownership of the child session. Callers must keep the
// child's session directory and merge this recovery metadata into its manifest
// instead of deleting it.
type SpawnRetainedData struct {
	Retained  bool      `json:"retained"`
	ID        string    `json:"id,omitempty"`
	SandboxOf string    `json:"sandbox_of,omitempty"`
	HolderPID int       `json:"holder_pid,omitempty"`
	AgentPID  int       `json:"agent_pid,omitempty"`
	Unit      string    `json:"unit,omitempty"`
	Socket    string    `json:"socket,omitempty"`
	BootID    string    `json:"boot_id,omitempty"`
	StartedAt time.Time `json:"started_at,omitempty"`
	State     string    `json:"state,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

func parseSpawnRetained(pe *proto.Error) (SpawnRetainedData, bool) {
	if pe == nil || len(pe.Data) == 0 {
		return SpawnRetainedData{}, false
	}
	var data SpawnRetainedData
	if json.Unmarshal(pe.Data, &data) != nil || !data.Retained {
		return SpawnRetainedData{}, false
	}
	return data, true
}

func applySpawnRetained(m *Manifest, d SpawnRetainedData) {
	if m == nil {
		return
	}
	if d.SandboxOf != "" && m.SandboxOf == "" {
		m.SandboxOf = d.SandboxOf
	}
	if d.HolderPID > 0 {
		m.Run.HolderPID = d.HolderPID
	}
	if d.AgentPID > 0 {
		m.Run.AgentPID = d.AgentPID
	}
	if d.Unit != "" {
		m.Run.Unit = d.Unit
	}
	if d.Socket != "" {
		m.Run.Socket = d.Socket
	}
	if d.BootID != "" {
		m.Run.BootID = d.BootID
	}
	if !d.StartedAt.IsZero() {
		m.Run.StartedAt = d.StartedAt
	}
	if d.State != "" {
		m.Status.State = d.State
	}
	if d.Reason != "" {
		m.Status.Reason = d.Reason
	}
	if m.Status.Since.IsZero() {
		m.Status.Since = time.Now().UTC()
	}
	if m.Status.Source == "" {
		m.Status.Source = "spawn"
	}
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

// childLockWait bounds how long primary-owned sandbox lifecycle operations wait
// for a child session's operation lock (such as a concurrent Rename). Tests may
// shorten it.
var childLockWait = 5 * time.Second

// withSandboxChildLock acquires childID's operation lock after the caller has
// already locked primaryID (primary-then-child lock ordering), reloads childID,
// verifies it still belongs to primaryID, and runs fn. A child that disappeared
// before locking returns (false, nil).
func withSandboxChildLock(primaryID, childID string, fn func(*Manifest) error) (bool, error) {
	unlock, err := lockSessionWait(childID, childLockWait)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isProtoErrorCode(err, "not_found") {
			return false, nil
		}
		return false, fmt.Errorf("lock child session %s: %w", childID, err)
	}
	defer unlock()
	fresh, lerr := LoadManifest(childID)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("reload child session %s: %w", childID, lerr)
	}
	if fresh.SandboxOf != primaryID {
		return false, nil
	}
	return true, fn(fresh)
}

// sandboxChildren returns all persisted child session manifests belonging to
// primaryID, sorted oldest-first. Missing session directories or vanished
// manifests are skipped; directory-read, permission and corrupt-manifest errors
// are returned alongside any readable children so lifecycle callers never treat
// an unreadable inventory as empty.
func sandboxChildren(primaryID string) ([]*Manifest, error) {
	ids, err := listSessionIDs()
	if err != nil {
		return nil, err
	}
	var out []*Manifest
	var errs []error
	for _, id := range ids {
		if id == primaryID {
			continue
		}
		m, lerr := LoadManifest(id)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("load session manifest %s: %w", id, lerr))
			continue
		}
		if m.SandboxOf != primaryID {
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
	if len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	return out, nil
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
		var nerr error
		name, nerr = defaultChildName(primary.Name, primary.ID, kind)
		if nerr != nil {
			return nil, nerr
		}
	}
	hostName := a.HostName
	if hostName == "" {
		hostName = primary.HostName
	}
	sandboxName := primary.SandboxName
	if sandboxName == "" {
		sandboxName = primary.Name
	}
	childEnv, term := buildChildEnv(primary, a, id, kind, hostName, sandboxName, agent, inline)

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
		HostName:    hostName,
		SandboxName: sandboxName,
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
	fillAgentManifest(cm, a.Argv, argv, a.InitialArgv, agent, known, inline, hooks, sessionUUID)

	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		return nil, err
	}
	if err := cm.Save(); err != nil {
		_ = removeSessionDir(paths.SessionDir(id))
		return nil, err
	}

	raw, err := HolderRequest(primary.ID, api.OpSpawn, SpawnSocketRequest{
		Manifest:  *cm,
		SecretEnv: secretEnv,
	}, 20*time.Second)
	if err != nil {
		return nil, handleSpawnRequestError(id, cm, err)
	}
	var updated Manifest
	if json.Unmarshal(raw, &updated) == nil && updated.ID == id {
		cm = &updated
	}
	info := infoFrom(cm, true)
	return &info, nil
}

func handleSpawnRequestError(id string, cm *Manifest, err error) error {
	var pe *proto.Error
	if errors.As(err, &pe) {
		if retained, ok := parseSpawnRetained(pe); ok {
			applySpawnRetained(cm, retained)
			_ = cm.Save()
			return err
		}
		if strings.Contains(pe.Message, "rollback failed") {
			return err
		}
		if !alive(id) {
			_ = removeSessionDir(paths.SessionDir(id))
		}
		return err
	}
	// Transport error or timeout: the supervisor may already have committed
	// and started the child. Keep its session directory and manifest so a
	// live session never disappears from inventory.
	return fmt.Errorf("confirm spawned session %s (it may still be starting or running): %w", id, err)
}

func resolveSandboxPrimaryID(inID string) (string, error) {
	if !validID(inID) {
		return "", noSessionErr(inID)
	}
	target, err := LoadManifest(inID)
	if err != nil {
		return "", noSessionErr(inID)
	}
	return sandboxRootID(target), nil
}

func loadRunningSandboxPrimary(inID string) (*Manifest, error) {
	if !validID(inID) {
		return nil, noSessionErr(inID)
	}
	target, err := LoadManifest(inID)
	if err != nil {
		return nil, noSessionErr(inID)
	}
	primaryID := sandboxRootID(target)
	primary := target
	if primaryID != target.ID {
		primary, err = LoadManifest(primaryID)
		if err != nil {
			return nil, UserError("not_found", "primary sandbox session "+primaryID+" is gone", "List sessions with `"+brand.Name+" ls`.")
		}
	}
	if !usesSupervisor(primary) {
		return nil, UserError("not_walled", primary.Name+" has no sandbox wall", "Use `"+brand.Name+" new <host> --dir` to start another session in the same folder.")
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

func buildChildEnv(primary *Manifest, a NewArgs, id, kind, hostName, sandboxName string, agent agents.Agent, inline bool) ([]string, string) {
	vars, term := baseTerminalEnvMap(a)
	walled := !isWallNone(primary)
	applyAgentEnv(vars, agent, inline, walled, walled)
	browserPath := ""
	if walled {
		if primary != nil && primary.Wall != nil && primary.Wall.Driver == "plain" {
			browserPath = filepath.Join(paths.GuestRuntimeDir(primary.ID), "browser")
		} else {
			browserPath = process.GuestRunDir() + "/browser"
		}
	}
	return applyUserAndIdentityEnvWithBrowser(sortedEnvMap(vars), a.Env, id, hostName, kind, sandboxName, browserPath), term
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

func defaultChildName(primaryName, primaryID, kind string) (string, error) {
	children, err := sandboxChildren(primaryID)
	if err != nil {
		return "", err
	}
	used := map[string]bool{primaryName: true}
	for _, c := range children {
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
		return base, nil
	}
	for n := 2; n < 1000; n++ {
		cand := base + strconv.Itoa(n)
		if !used[cand] {
			return cand, nil
		}
	}
	return base + "-" + NewID()[:4], nil
}
