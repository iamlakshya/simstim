package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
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

var errSaveLinkLost = errors.New("session link closed during image save")

func (s *Supervisor) imageStore() *image.Store {
	if s.opt.ImageStoreDir != "" {
		return image.NewStore(s.opt.ImageStoreDir)
	}
	return host.ImageStore()
}

func (s *Supervisor) saveConverterMemoryMax() int64 {
	if s.opt.SaveConverterMemoryMax > 0 {
		return s.opt.SaveConverterMemoryMax
	}
	return host.SaveConverterMemoryMax
}

func (s *Supervisor) checkSaveRoom(store *image.Store, snap *host.Manifest, hostLabel string) error {
	baseBytes := host.StoredImageSize(store, snap)
	if s.opt.SaveRoomCheck != nil {
		return s.opt.SaveRoomCheck(store.Dir, baseBytes, hostLabel)
	}
	return host.CheckImageSaveRoom(store.Dir, baseBytes, hostLabel)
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
		pe := supervisorImageError(err, "")
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}

	s.mu.Lock()
	if s.ended || s.stopping || s.saveClosing {
		label := sessionLabel(s.m, s.id)
		hostName := s.m.HostName
		s.mu.Unlock()
		fail("sandbox_stopped", label+" is stopped; start it before saving an image",
			fmt.Sprintf("%s resume %s", brand.Name, imageSaveTargetArg(hostName, label, s.id)))
		return
	}
	s.saveActive++
	snap := snapshotManifest(s.m)
	s.mu.Unlock()
	defer s.finishImageSaveActive()

	label := sessionLabel(&snap, s.id)
	hostLabel := hostPlaceholder(snap.HostName)
	targetArg := imageSaveTargetArg(snap.HostName, label, s.id)
	unlockSave, perr := s.acquireImageSave(&snap, label, hostLabel, targetArg)
	if perr != nil {
		fail(perr.Code, perr.Message, perr.Hint)
		return
	}
	defer unlockSave()

	store := s.imageStore()
	if err := s.checkSaveRoom(store, &snap, hostLabel); err != nil {
		pe := supervisorImageError(err, targetArg)
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}

	ctx, stopSaveCtx := s.newImageSaveContext()
	defer stopSaveCtx()

	guestHome := snap.Wall.GuestHome
	if guestHome == "" {
		guestHome = api.DefaultGuestHome
	}
	wsGuest := snap.Wall.WorkspaceGuest
	if wsGuest == "" {
		wsGuest = "/work"
	}

	changes, perr := s.fetchGuestChanges(ctx, guestHome, targetArg)
	if perr != nil {
		fail(perr.Code, perr.Message, perr.Hint)
		return
	}

	secrets, err := s.collectSaveSecrets(a.Secrets)
	if err != nil {
		fail("image_save_failed", fmt.Sprintf("read host secrets for scan: %v", err), "Check the host auth file permissions and try again.")
		return
	}
	defer clear(secrets)
	sentinels, err := s.collectSaveSentinels(ctx)
	if err != nil {
		fail("image_save_failed", fmt.Sprintf("read active egress sentinels: %v", err), "Check that the session egress process is running and try again.")
		return
	}
	defer clear(sentinels)
	decoys := s.collectSaveDecoys()
	defer clear(decoys)
	decoyPaths := s.collectSaveDecoyPaths(guestHome)

	saveID := image.NewSaveID()
	stageDir, err := store.IncomingDir(saveID)
	if err != nil {
		pe := supervisorImageError(err, targetArg)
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
		if s.sessionStopped() || isLostSaveLinkError(err) {
			pe := stoppedDuringSaveError(targetArg)
			fail(pe.Code, pe.Message, pe.Hint)
			return
		}
		fail("image_save_failed", fmt.Sprintf("open guest layer stream: %v", err), "Check that the microvm is still running and try again.")
		return
	}
	defer st.Close()

	memMax := s.saveConverterMemoryMax()
	memLimit := host.SaveConverterMemoryLimit
	if s.opt.SaveConverterMemoryMax > 0 {
		memLimit = memMax * 3 / 4
	}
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
		MemoryLimit:    memLimit,
	}
	meta, err := s.runSaveConverter(ctx, st, stageDir, saveID, cfg, memMax, hostLabel)
	cfg.ClearSensitive()
	if err != nil {
		_ = image.RemoveTree(stageDir)
		if ie, ok := image.AsError(err); ok && ie.Code == image.CodeSecret {
			pe := supervisorImageError(err, targetArg)
			fail(pe.Code, pe.Message, pe.Hint)
			return
		}
		if errors.Is(err, errSaveLinkLost) || s.sessionStopped() {
			pe := stoppedDuringSaveError(targetArg)
			fail(pe.Code, pe.Message, pe.Hint)
			return
		}
		pe := supervisorImageError(err, targetArg)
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

func (s *Supervisor) acquireImageSave(snap *host.Manifest, label, hostLabel, targetArg string) (func(), *proto.Error) {
	if snap.Wall == nil || snap.Wall.Level != api.LevelMicroVM {
		level := api.LevelNone
		if snap.Wall != nil && snap.Wall.Level != "" {
			level = snap.Wall.Level
		}
		return nil, &proto.Error{
			Code:    image.CodeWall,
			Message: fmt.Sprintf("image save needs a microvm sandbox, and %s runs at %s", label, level),
			Hint:    fmt.Sprintf("Start a microvm session with %s new %s --wall microvm, set it up there, then save.", brand.Name, hostLabel),
		}
	}
	if !s.saveImageMu.TryLock() {
		if s.sessionStopped() {
			return nil, &proto.Error{
				Code:    "sandbox_stopped",
				Message: label + " is stopped; start it before saving an image",
				Hint:    fmt.Sprintf("%s resume %s", brand.Name, targetArg),
			}
		}
		return nil, &proto.Error{
			Code:    "busy",
			Message: "another image save is already running for " + label,
			Hint:    "Wait for it to finish and try again.",
		}
	}
	if s.sessionStopped() {
		s.saveImageMu.Unlock()
		return nil, &proto.Error{
			Code:    "sandbox_stopped",
			Message: label + " is stopped; start it before saving an image",
			Hint:    fmt.Sprintf("%s resume %s", brand.Name, targetArg),
		}
	}
	return s.saveImageMu.Unlock, nil
}

func (s *Supervisor) newImageSaveContext() (context.Context, func()) {
	ctx, cancel := context.WithTimeout(context.Background(), saveImageTimeout)
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-s.doneCh:
			cancel()
		case <-stopWatch:
		}
	}()
	return ctx, func() {
		close(stopWatch)
		cancel()
		<-watchDone
	}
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
		pe := supervisorImageError(err, "")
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
		pe := supervisorImageError(err, "")
		fail(pe.Code, pe.Message, pe.Hint)
		return
	}
	raw, _ := json.Marshal(api.OKResult{OK: true})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: raw})
}

func (s *Supervisor) fetchGuestChanges(ctx context.Context, guestHome, targetArg string) ([]string, *proto.Error) {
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
			if s.sessionStopped() || isLostSaveLinkError(err) {
				return nil, stoppedDuringSaveError(targetArg)
			}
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

func (s *Supervisor) runSaveConverter(ctx context.Context, r io.ReadCloser, stageDir, saveID string, cfg image.SaveStageConfig, memMax int64, hostLabel string) (image.SaveMeta, error) {
	if !s.opt.InProcessSaveConverter {
		exe := s.opt.ConverterExe
		if exe == "" {
			exe = s.opt.EgressExe
		}
		if exe != "" {
			return runJailedSaveConverter(ctx, exe, r, stageDir, saveID, cfg, memMax, hostLabel, s.sessionStopped)
		}
	}
	return image.StageSaveFromTar(r, stageDir, saveID, cfg)
}

// ensure os import stays used across platforms.
var _ = os.PathSeparator
