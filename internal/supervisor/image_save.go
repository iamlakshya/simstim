package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	saveChangesTimeout = 30 * time.Second
	saveImageTimeout   = 15 * time.Minute
	maxSaveChangePaths = 100_000
	maxSaveChangeBytes = 8 << 20
)

func (s *Supervisor) imageStore() *image.Store {
	if s.opt.ImageStoreDir != "" {
		return image.NewStore(s.opt.ImageStoreDir)
	}
	return host.ImageStore()
}

func (s *Supervisor) handleImageSave(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a api.ImageSaveArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		fail("bad_request", "invalid image.save request", "Update the client.")
		return
	}
	defer clear(a.Secrets)

	if err := image.ValidateSaveRef(a.Ref); err != nil {
		pe := supervisorImageError(err, "", "")
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}

	s.mu.Lock()
	if s.ended || s.stopping {
		label := sessionLabel(s.m, s.id)
		hostName := s.m.HostName
		s.mu.Unlock()
		fail("sandbox_stopped", label+" is stopped; start it before saving an image",
			fmt.Sprintf("%s resume %s/%s", brand.Name, hostPlaceholder(hostName), label))
		return
	}
	snap := snapshotManifest(s.m)
	s.mu.Unlock()

	label := sessionLabel(&snap, s.id)
	hostLabel := hostPlaceholder(snap.HostName)
	if snap.Wall == nil || snap.Wall.Level != api.LevelMicroVM {
		level := api.LevelNone
		if snap.Wall != nil && snap.Wall.Level != "" {
			level = snap.Wall.Level
		}
		fail(image.CodeWall,
			fmt.Sprintf("image save needs a microvm sandbox, and %s runs at %s", label, level),
			fmt.Sprintf("%s new %s --wall microvm, set it up there, then save", brand.Name, hostLabel))
		return
	}

	s.saveImageMu.Lock()
	defer s.saveImageMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), saveImageTimeout)
	defer cancel()

	guestHome := snap.Wall.GuestHome
	if guestHome == "" {
		guestHome = api.DefaultGuestHome
	}
	wsGuest := snap.Wall.WorkspaceGuest
	if wsGuest == "" {
		wsGuest = "/work"
	}

	changes, perr := s.fetchGuestChanges(ctx, guestHome)
	if perr != nil {
		fail(perr.Code, perr.Message, perr.Hint)
		return
	}

	secrets := s.collectSaveSecrets(a.Secrets)
	defer clear(secrets)
	sentinels := s.collectSaveSentinels(ctx)
	defer clear(sentinels)
	decoys := s.collectSaveDecoys()
	defer clear(decoys)
	decoyPaths := s.collectSaveDecoyPaths(guestHome)

	store := s.imageStore()
	saveID := image.NewSaveID()
	stageDir, err := store.IncomingDir(saveID)
	if err != nil {
		pe := supervisorImageError(err, hostLabel, label)
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}
	if err := paths.EnsurePrivateDir(stageDir); err != nil {
		fail("image_save_failed", fmt.Sprintf("create staging folder: %v", err), "Check free disk space and permissions on the host.")
		return
	}

	layerHdr := guest.LayerHeader{
		GuestHome:      guestHome,
		WorkspaceGuest: wsGuest,
		StateDirs:      slices.Clone(snap.Wall.StateDirs),
		CacheDirs:      slices.Clone(snap.Wall.CacheDirs),
		DecoyPaths:     slices.Clone(decoyPaths),
	}
	st, err := s.link.Open(ctx, link.KindLayer, layerHdr)
	if err != nil {
		_ = image.RemoveTree(stageDir)
		fail("image_save_failed", fmt.Sprintf("open guest layer stream: %v", err), "Check that the microvm is still running and try again.")
		return
	}
	defer st.Close()

	cfg := image.SaveStageConfig{
		Ref:            a.Ref,
		Arch:           runtime.GOARCH,
		Changes:        changes,
		GuestHome:      guestHome,
		WorkspaceGuest: wsGuest,
		StateDirs:      slices.Clone(snap.Wall.StateDirs),
		CacheDirs:      slices.Clone(snap.Wall.CacheDirs),
		PathDirs:       extractPathDirs(snap.Env),
		DecoyPaths:     decoyPaths,
		Secrets:        secrets,
		Sentinels:      sentinels,
		Decoys:         decoys,
	}
	meta, err := s.runSaveConverter(ctx, st, stageDir, saveID, cfg)
	cfg.ClearSensitive()
	if err != nil {
		_ = image.RemoveTree(stageDir)
		pe := supervisorImageError(err, hostLabel, label)
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}

	res := api.ImageSaveResult{
		SaveID:  saveID,
		Ref:     meta.Ref,
		Size:    meta.Size,
		Flagged: meta.Flagged,
		Skipped: meta.Skipped,
	}
	raw, _ := json.Marshal(res)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
}

func (s *Supervisor) handleImageKeep(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a api.ImageKeepArgs
	if err := json.Unmarshal(req.Args, &a); err != nil || strings.TrimSpace(a.SaveID) == "" {
		fail("bad_request", "image.keep requires a save_id", "Update the client.")
		return
	}

	s.saveImageMu.Lock()
	defer s.saveImageMu.Unlock()

	rec, meta, err := s.imageStore().KeepSaved(a.SaveID)
	if err != nil {
		pe := supervisorImageError(err, "", "")
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}

	s.mu.Lock()
	wallLvl, driver := "", ""
	if s.m != nil && s.m.Wall != nil {
		wallLvl, driver = s.m.Wall.Level, s.m.Wall.Driver
	}
	s.mu.Unlock()

	s.audit.Record(AuditEntry{
		Event:   "image_save",
		Session: s.id,
		Wall:    wallLvl,
		Driver:  driver,
		Detail:  fmt.Sprintf("ref=%s digest=%s flagged=%d skipped=%d", rec.Ref, rec.Digest, len(meta.Flagged), meta.SkippedTotal),
	})

	raw, _ := json.Marshal(rec)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
}

func (s *Supervisor) handleImageDrop(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a api.ImageDropArgs
	if err := json.Unmarshal(req.Args, &a); err != nil || strings.TrimSpace(a.SaveID) == "" {
		fail("bad_request", "image.drop requires a save_id", "Update the client.")
		return
	}

	s.saveImageMu.Lock()
	defer s.saveImageMu.Unlock()

	if err := s.imageStore().DropSaved(a.SaveID); err != nil {
		pe := supervisorImageError(err, "", "")
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}
	raw, _ := json.Marshal(api.OKResult{OK: true})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
}

func (s *Supervisor) fetchGuestChanges(ctx context.Context, guestHome string) ([]string, *proto.Error) {
	var (
		out        []string
		totalBytes int
		offset     int
	)
	for {
		cctx, cancel := context.WithTimeout(ctx, saveChangesTimeout)
		resp, err := s.ctlCallWithMax(cctx, "changes", guest.ChangesReq{Offset: offset, GuestHome: guestHome}, proto.MaxFrame)
		cancel()
		if err != nil {
			return nil, &proto.Error{Code: "image_save_failed", Message: fmt.Sprintf("read guest changes: %v", err), Hint: "Check that the microvm is still running and try again."}
		}
		if !resp.OK {
			return nil, cleanGuestError(resp.Error, "image_save_failed", "guest could not list changes", "Try again.")
		}
		var page guest.ChangesResp
		if err := json.Unmarshal(resp.Result, &page); err != nil {
			return nil, &proto.Error{Code: "image_save_failed", Message: "invalid changes reply from guest", Hint: "Try again."}
		}
		for _, p := range page.Paths {
			cost := len(p) + 4
			if len(out) >= maxSaveChangePaths || totalBytes+cost > maxSaveChangeBytes {
				return out, nil
			}
			out = append(out, p)
			totalBytes += cost
		}
		if page.NextOffset <= offset || len(page.Paths) == 0 {
			break
		}
		offset = page.NextOffset
	}
	return out, nil
}

func (s *Supervisor) collectSaveSecrets(clientSecrets map[string]api.Secret) map[string]string {
	out := make(map[string]string, len(clientSecrets)+4)
	for k, v := range clientSecrets {
		if k != "" && v != "" {
			out[k] = string(v)
		}
	}
	cred, needed, err := s.hostSubscriptionCredential()
	if needed && err == nil {
		defer clearBoundCredentials([]egress.BoundCredential{cred})
		name := cred.Name
		if name == "" {
			name = "SUBSCRIPTION_AUTH"
		}
		if cred.Value != "" {
			out[name] = string(cred.Value)
		}
		if cred.OAuth != nil {
			if cred.OAuth.RefreshToken != "" {
				out[name+"_REFRESH"] = string(cred.OAuth.RefreshToken)
			}
			if cred.OAuth.IDToken != "" {
				out[name+"_ID_TOKEN"] = string(cred.OAuth.IDToken)
			}
		}
	}
	return out
}

func (s *Supervisor) collectSaveSentinels(ctx context.Context) map[string]string {
	out := make(map[string]string, len(s.opt.Sentinels)+4)
	for k, v := range s.opt.Sentinels {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	if s.egress != nil {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := s.egress.Sentinels(sctx)
		cancel()
		if err == nil {
			for k, v := range got {
				if k != "" && v != "" {
					out[k] = v
				}
			}
		}
	}
	return out
}

func (s *Supervisor) collectSaveDecoys() map[string]string {
	out := maps.Clone(s.opt.DecoyValues)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.decoyTripwires) == 0 {
		return out
	}
	if out == nil {
		out = make(map[string]string, len(s.decoyTripwires)*2)
	}
	for _, tw := range s.decoyTripwires {
		base := "decoy_" + strings.TrimSpace(tw.Name)
		if base == "decoy_" {
			base = "decoy"
		}
		for i, v := range tw.Values {
			if v == "" {
				continue
			}
			key := base
			if len(tw.Values) > 1 {
				key = base + "_" + strconv.Itoa(i+1)
			}
			out[key] = v
		}
	}
	return out
}

func (s *Supervisor) collectSaveDecoyPaths(guestHome string) []string {
	out := slices.Clone(s.opt.DecoyPaths)
	home := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(guestHome), "/"))
	if rels, err := proto.DecoyPaths(); err == nil {
		for _, rel := range rels {
			if rel == "" {
				continue
			}
			p := path.Join(home, rel)
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func (s *Supervisor) runSaveConverter(ctx context.Context, r io.ReadCloser, stageDir, saveID string, cfg image.SaveStageConfig) (image.SaveMeta, error) {
	if !s.opt.InProcessSaveConverter {
		exe := s.opt.ConverterExe
		if exe == "" {
			exe = s.opt.EgressExe
		}
		if exe != "" {
			return runJailedSaveConverter(ctx, exe, r, stageDir, saveID, cfg)
		}
	}
	return image.StageSaveFromTar(r, stageDir, saveID, cfg)
}

func supervisorImageError(err error, hostLabel, sessLabel string) *proto.Error {
	if err == nil {
		return nil
	}
	var pe *proto.Error
	if errors.As(err, &pe) {
		return pe
	}
	if ie, ok := image.AsError(err); ok {
		hint := ie.Hint
		if ie.Code == image.CodeSecret && hostLabel != "" && sessLabel != "" {
			hint = fmt.Sprintf("Remove it with `%s shell %s/%s`, then save again.", brand.Name, hostLabel, sessLabel)
		}
		return &proto.Error{Code: ie.Code, Message: ie.Message, Hint: hint}
	}
	return &proto.Error{Code: "image_save_failed", Message: err.Error(), Hint: "Check the session logs and try again."}
}

func extractPathDirs(env []string) []string {
	for _, kv := range env {
		if val, ok := strings.CutPrefix(kv, "PATH="); ok {
			var dirs []string
			for _, d := range strings.Split(val, ":") {
				d = strings.TrimSpace(d)
				if d == "" || d == "/opt/agents/bin" || strings.HasPrefix(d, "/opt/agents/") {
					continue
				}
				dirs = append(dirs, d)
			}
			return dirs
		}
	}
	return nil
}

func sessionLabel(m *host.Manifest, fallback string) string {
	if m != nil && strings.TrimSpace(m.Name) != "" {
		return strings.TrimSpace(m.Name)
	}
	return fallback
}

func hostPlaceholder(hostName string) string {
	if s := strings.TrimSpace(hostName); s != "" {
		return s
	}
	return "<host>"
}

// ensure os import stays used across platforms.
var _ = os.PathSeparator
