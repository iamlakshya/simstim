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

var (
	errSaveLinkLost            = errors.New("session link closed during image save")
	errSaveScopeTeardownFailed = errors.New("save converter scope teardown unconfirmed")
)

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
	var a api.ImageSaveArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		writeResponse(w, req.ID, nil, &proto.Error{Code: "bad_request", Message: "invalid image.save request", Hint: "Update the client."})
		return
	}
	defer clear(a.Secrets)

	if err := image.ValidateSaveRef(a.Ref); err != nil {
		writeResponse(w, req.ID, nil, supervisorImageError(err, ""))
		return
	}

	s.mu.Lock()
	if s.ended || s.stopping || s.saveClosing {
		label := sessionLabel(s.m, s.id)
		hostName := s.m.HostName
		s.mu.Unlock()
		writeResponse(w, req.ID, nil, &proto.Error{
			Code:    "sandbox_stopped",
			Message: label + " is stopped; start it before saving an image",
			Hint:    fmt.Sprintf("%s resume %s", brand.Name, imageSaveTargetArg(hostName, label, s.id)),
		})
		return
	}
	s.saveActive++
	snap := snapshotManifest(s.m)
	s.mu.Unlock()
	// Keep saveActive held across writeResponse so finishSandboxExit's
	// waitActiveImageSaves waits for any sandbox_stopped reply before closing
	// client connections, while saveImageMu is released inside execImageSave
	// before writeResponse runs.
	defer s.finishImageSaveActive()

	res, perr := s.execImageSave(a, &snap)
	clear(a.Secrets)
	writeResponse(w, req.ID, res, perr)
}

func (s *Supervisor) execImageSave(a api.ImageSaveArgs, snap *host.Manifest) (*api.ImageSaveResult, *proto.Error) {
	label := sessionLabel(snap, s.id)
	hostLabel := hostPlaceholder(snap.HostName)
	targetArg := imageSaveTargetArg(snap.HostName, label, s.id)
	unlockSave, perr := s.acquireImageSave(snap, label, hostLabel, targetArg)
	if perr != nil {
		return nil, perr
	}
	defer unlockSave()

	store := s.imageStore()
	if err := s.checkSaveRoom(store, snap, hostLabel); err != nil {
		return nil, supervisorImageError(err, targetArg)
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
		return nil, perr
	}

	secrets, err := s.collectSaveSecrets(a.Secrets)
	if err != nil {
		return nil, &proto.Error{Code: "image_save_failed", Message: fmt.Sprintf("read host secrets for scan: %v", err), Hint: "Check the host auth file permissions and try again."}
	}
	defer clear(secrets)
	sentinels, err := s.collectSaveSentinels(ctx)
	if err != nil {
		return nil, &proto.Error{Code: "image_save_failed", Message: fmt.Sprintf("read active egress sentinels: %v", err), Hint: "Check that the session egress process is running and try again."}
	}
	defer clear(sentinels)
	decoys := s.collectSaveDecoys()
	defer clear(decoys)
	decoyPaths := s.collectSaveDecoyPaths(guestHome)

	saveID := image.NewSaveID()
	stageDir, err := store.IncomingDir(saveID)
	if err != nil {
		return nil, supervisorImageError(err, targetArg)
	}
	unlockInc, err := store.LockIncoming(saveID)
	if err != nil {
		return nil, &proto.Error{Code: "image_save_failed", Message: fmt.Sprintf("lock staging folder: %v", err), Hint: "Check permissions on the host image store and try again."}
	}
	removeIncLock := false
	defer func() {
		unlockInc(removeIncLock)
	}()
	if err := paths.EnsurePrivateDir(stageDir); err != nil {
		removeIncLock = true
		return nil, &proto.Error{Code: "image_save_failed", Message: fmt.Sprintf("create staging folder: %v", err), Hint: "Check free disk space and permissions on the host."}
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
		if image.RemoveTree(stageDir) == nil {
			removeIncLock = true
		}
		if s.sessionStopped() || isLostSaveLinkError(err) {
			return nil, stoppedDuringSaveError(targetArg)
		}
		return nil, &proto.Error{Code: "image_save_failed", Message: fmt.Sprintf("open guest layer stream: %v", err), Hint: "Check that the microvm is still running and try again."}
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
		removeIncLock = true
		return nil, handleFailedSaveConverter(stageDir, err, s.sessionStopped(), targetArg)
	}

	return &api.ImageSaveResult{
		SaveID:  saveID,
		Ref:     meta.Ref,
		Size:    meta.Size,
		Flagged: meta.Flagged,
		Skipped: meta.Skipped,
	}, nil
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
	rec, perr := s.execImageKeep(req)
	writeResponse(w, req.ID, rec, perr)
}

func (s *Supervisor) execImageKeep(req proto.Request) (*api.ImageRecord, *proto.Error) {
	var a api.ImageKeepArgs
	if err := json.Unmarshal(req.Args, &a); err != nil || strings.TrimSpace(a.SaveID) == "" {
		return nil, &proto.Error{Code: "bad_request", Message: "image.keep requires a save_id", Hint: "Update the client."}
	}

	s.saveImageMu.Lock()
	defer s.saveImageMu.Unlock()

	rec, meta, err := s.imageStore().KeepSaved(a.SaveID)
	if err != nil {
		return nil, supervisorImageError(err, "")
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

	return &rec, nil
}

func (s *Supervisor) handleImageDrop(w *proto.Writer, req proto.Request) {
	perr := s.execImageDrop(req)
	var res any
	if perr == nil {
		res = api.OKResult{OK: true}
	}
	writeResponse(w, req.ID, res, perr)
}

func (s *Supervisor) execImageDrop(req proto.Request) *proto.Error {
	var a api.ImageDropArgs
	if err := json.Unmarshal(req.Args, &a); err != nil || strings.TrimSpace(a.SaveID) == "" {
		return &proto.Error{Code: "bad_request", Message: "image.drop requires a save_id", Hint: "Update the client."}
	}

	s.saveImageMu.Lock()
	defer s.saveImageMu.Unlock()

	if err := s.imageStore().DropSaved(a.SaveID); err != nil {
		return supervisorImageError(err, "")
	}
	return nil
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

func handleFailedSaveConverter(stageDir string, err error, sessionStopped bool, targetArg string) *proto.Error {
	if errors.Is(err, errSaveScopeTeardownFailed) {
		// Keep stageDir while converter scope teardown is unconfirmed so
		// surviving scope processes do not race with staging directory removal.
		return supervisorImageError(err, targetArg)
	}
	_ = image.RemoveTree(stageDir)
	if ie, ok := image.AsError(err); ok && ie.Code == image.CodeSecret {
		return supervisorImageError(err, targetArg)
	}
	if errors.Is(err, errSaveLinkLost) || sessionStopped {
		return stoppedDuringSaveError(targetArg)
	}
	return supervisorImageError(err, targetArg)
}

// ensure os import stays used across platforms.
var _ = os.PathSeparator
