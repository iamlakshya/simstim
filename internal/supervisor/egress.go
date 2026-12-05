package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

func (s *Supervisor) initEgress() error {
	if s.opt.Egress != nil {
		return s.attachExistingEgress()
	}
	if !s.willRunEgress() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.mu.Lock()
	if s.m.Wall != nil && s.m.Wall.ModelBudget > 0 && s.m.Usage == nil {
		s.m.Usage = &api.SessionUsage{Budget: s.m.Wall.ModelBudget}
	}
	initUsage := s.m.Usage.Clone()
	sessionLabel := s.id
	if s.m.Name != "" {
		sessionLabel = s.m.Name
	}
	agentKind := s.m.Agent.Kind
	taskLine := s.m.Task
	profileName, repoName, wsHost := "", "", ""
	policyTOML := ""
	dnsMode := egress.DNSMode("")
	var extraAgents []string
	if s.m.Wall != nil {
		profileName = s.m.Wall.Profile
		repoName = s.m.Wall.Repo
		wsHost = s.m.Wall.WorkspaceHost
		extraAgents = slices.Clone(s.m.Wall.ExtraAgents)
		if len(s.m.Layers) > 0 {
			var rerr error
			policyTOML, rerr = host.RebuildPolicyTOML(s.m)
			if rerr != nil {
				s.mu.Unlock()
				return fmt.Errorf("supervisor: rebuild egress policy: %w", rerr)
			}
		} else {
			policyTOML = s.m.Wall.PolicyTOML
			if policyTOML == "" && (s.m.Wall.Preset != "" || s.m.Wall.NetworkLAN != nil) {
				if s.m.Wall.Preset != "" {
					policyTOML += fmt.Sprintf("[sandbox]\npreset = %q\n", s.m.Wall.Preset)
				}
				if s.m.Wall.NetworkLAN != nil {
					policyTOML += fmt.Sprintf("[network]\nlan = %t\n", *s.m.Wall.NetworkLAN)
				}
			}
		}
		if isMicroVMDriver(s.m.Wall.Driver) {
			dnsMode = egress.DNSModeSynthetic
		}
	}
	layersCopy := s.m.Layers
	s.mu.Unlock()
	args := egress.StartArgs{
		Session:       sessionLabel,
		SessionID:     s.id,
		Agent:         agentKind,
		Profile:       profileName,
		Repo:          repoName,
		Ecosystems:    detectWorkspaceEcosystems(wsHost),
		Task:          taskLine,
		PolicyTOML:    policyTOML,
		DNSMode:       dnsMode,
		GatewayRoutes: s.gatewayRoutes(),
		Decoys:        s.decoyTripwires,
		InitialUsage:  initUsage,
		FeedData:      loadHostFeedBytes(s.log),
	}
	starter := s.opt.EgressStarter
	if starter == nil {
		starter = func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
			return startEgressProcess(ctx, id, s.opt.EgressExe, args, sink)
		}
	}
	client, stopFn, err := starter(ctx, s.id, args, s.recordEgressAudit)
	if err != nil {
		return err
	}
	s.egress = client
	s.egress.SetHoldSink(s.handleHoldState)
	s.egressStop = stopFn
	if !grant.HasLockdownLayer(layersCopy) {
		replayCtx, replayCancel := context.WithTimeout(context.Background(), 5*time.Second)
		rerr := replayTimedSessionGrants(replayCtx, s.egress, layersCopy)
		replayCancel()
		if rerr != nil {
			s.closeEgress()
			s.egress = nil
			return rerr
		}
	}
	for _, extra := range extraAgents {
		s.allowAgentEgress(ctx, extra)
	}
	return nil
}

func (s *Supervisor) attachExistingEgress() error {
	s.egress = s.opt.Egress
	s.egress.SetHoldSink(s.handleHoldState)
	if len(s.decoyTripwires) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.egress.ArmDecoys(ctx, s.decoyTripwires); err != nil {
		return fmt.Errorf("arm decoys on egress: %w", err)
	}
	return nil
}

func (s *Supervisor) closeEgress() {
	s.egressMu.Lock()
	stopFn := s.egressStop
	s.egressStop = nil
	s.egressMu.Unlock()
	if stopFn != nil {
		stopFn()
	}
}

const maxHostFeedFileBytes = 32 << 20

// loadHostFeedBytes reads the host's installed malicious-package feed file
// (if present and within the size cap) so the egress process can load it into
// memory before dropping filesystem access. Missing files silently fall back
// to the embedded feed; unusable existing files log a warning before falling
// back.
func loadHostFeedBytes(log *slog.Logger) []byte {
	p := paths.FeedFile()
	if p == "" {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && log != nil {
			log.Warn("host package feed unreadable; using embedded feed", "path", p, "err", err)
		}
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxHostFeedFileBytes {
		if log != nil {
			log.Warn("host package feed skipped; using embedded feed", "path", p, "err", err)
		}
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxHostFeedFileBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxHostFeedFileBytes {
		if log != nil {
			log.Warn("host package feed read failed or exceeded size cap; using embedded feed", "path", p, "err", err)
		}
		return nil
	}
	return raw
}

func (s *Supervisor) recordEgressAudit(ev egress.AuditEvent) {
	// AuditEvent.Secret holds the secret's name only, never its value.
	detail, _ := json.Marshal(ev)
	s.audit.Record(AuditEntry{
		Event:   "egress",
		Session: s.id,
		Detail:  string(detail),
	})
	s.handleEgressUsageAndBudget(ev)
	s.handleSecretMisuseAudit(ev)
	s.emitEgressWatchEvent(ev)
	if ev.Minted > 0 || ev.Rule == "secret_minted" {
		s.mu.Lock()
		s.alertEvent(alerts.SecretMinted)
		s.mu.Unlock()
	}
}

func startEgressProcess(ctx context.Context, id, exe string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
	supFile, childFile, err := procrun.SocketpairCLOEXEC()
	if err != nil {
		return nil, nil, fmt.Errorf("create egress socket pair: %w. Try: check open file limits on the host", err)
	}

	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = supFile.Close()
		_ = childFile.Close()
		return nil, nil, fmt.Errorf("open /dev/null for egress: %w", err)
	}

	cmd := exec.CommandContext(context.WithoutCancel(ctx), exe, "egress", id)
	cmd.Stdin = devnull
	cmd.Stdout = devnull
	cmd.Stderr = devnull
	cmd.WaitDelay = procrun.DefaultReapWaitDelay
	cmd.ExtraFiles = []*os.File{childFile}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	startErr := cmd.Start()
	_ = devnull.Close()
	_ = childFile.Close()
	if startErr != nil {
		_ = supFile.Close()
		return nil, nil, fmt.Errorf("start egress process: %w. Try: check the host helper installation", startErr)
	}

	conn, err := net.FileConn(supFile)
	_ = supFile.Close()
	if err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return nil, nil, fmt.Errorf("wrap egress link socket: %w", err)
	}

	var proc procrun.ProcessGuard
	proc.SetPID(cmd.Process.Pid)
	done := make(chan struct{})
	go func() {
		_ = proc.Reap(cmd)
		close(done)
	}()

	stopChild := func() {
		select {
		case <-done:
			return
		default:
		}
		_, _ = proc.WithLivePID(done, func(pid int) error {
			return syscall.Kill(pid, syscall.SIGTERM)
		})
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			_, _ = proc.WithLivePID(done, func(pid int) error {
				return syscall.Kill(-pid, syscall.SIGKILL)
			})
			<-done
		}
	}

	cl, err := egress.NewClient(ctx, conn, args, sink)
	if err != nil {
		_ = conn.Close()
		stopChild()
		return nil, nil, fmt.Errorf("init egress process: %w", err)
	}

	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cl.Close()
			stopChild()
		})
	}
	return cl, stop, nil
}

// linkAcceptLoop accepts guest-initiated streams on s.link (such as KindEgress
// and KindDNS) and bridges them to the trusted egress process.
func (s *Supervisor) linkAcceptLoop() {
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-s.doneCh:
			cancel()
		case <-s.link.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() {
		cancel()
		<-watchDone
	}()
	for {
		st, err := s.link.Accept(ctx)
		if err != nil {
			return
		}
		switch st.Kind() {
		case link.KindEgress:
			s.wg.Add(1)
			go func(stream *link.Stream) {
				defer s.wg.Done()
				s.bridgeEgressStream(ctx, stream)
			}(st)
		case link.KindDNS:
			s.wg.Add(1)
			go func(stream *link.Stream) {
				defer s.wg.Done()
				s.bridgeDNSStream(ctx, stream)
			}(st)
		case link.KindAgent:
			s.wg.Add(1)
			go func(stream *link.Stream) {
				defer s.wg.Done()
				s.serveAgentStream(ctx, stream)
			}(st)
		default:
			_ = st.Close()
		}
	}
}

func (s *Supervisor) bridgeEgressStream(ctx context.Context, guestSt *link.Stream) {
	defer func() { _ = guestSt.Close() }()
	if s.egress == nil {
		return
	}
	var hdr egress.StreamHeader
	if err := guestSt.Header(&hdr); err != nil {
		return
	}
	up, err := s.egress.OpenEgress(ctx, hdr)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	spliceLinkStreams(ctx, guestSt, up)
}

func (s *Supervisor) bridgeDNSStream(ctx context.Context, guestSt *link.Stream) {
	defer func() { _ = guestSt.Close() }()
	if s.egress == nil {
		return
	}
	up, err := s.egress.OpenDNS(ctx)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	spliceLinkStreams(ctx, guestSt, up)
}

func spliceLinkStreams(ctx context.Context, a, b *link.Stream) {
	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(b, a); errors.Is(err, link.ErrRefused) {
			_ = b.CloseRefused()
			return
		}
		_ = b.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(a, b); errors.Is(err, link.ErrRefused) {
			_ = a.CloseRefused()
			return
		}
		_ = a.CloseWrite()
	}()
	wg.Wait()
}

// detectWorkspaceEcosystems inspects only top-level manifest filenames in dir
// on the trusted host (never reading file contents) so the classifier judge can
// see which ecosystems the repository uses (isolation spec 7.8).
func detectWorkspaceEcosystems(dir string) []string {
	if dir == "" {
		return nil
	}
	type probe struct {
		file string
		eco  string
	}
	probes := []probe{
		{"go.mod", "go"},
		{"package.json", "node"},
		{"pyproject.toml", "python"},
		{"requirements.txt", "python"},
		{"setup.py", "python"},
		{"Pipfile", "python"},
		{"Cargo.toml", "rust"},
		{"Gemfile", "ruby"},
		{"pom.xml", "java"},
		{"build.gradle", "java"},
		{"build.gradle.kts", "java"},
		{"composer.json", "php"},
		{"mix.exs", "elixir"},
		{"Package.swift", "swift"},
		{"Dockerfile", "docker"},
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range probes {
		if seen[p.eco] {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, p.file)); err == nil && !fi.IsDir() {
			seen[p.eco] = true
			out = append(out, p.eco)
		}
	}
	return out
}
