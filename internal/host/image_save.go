package host

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	bridgeImageSaveTimeout = 15 * time.Minute
	bridgeImageKeepTimeout = 2 * time.Minute
	bridgeImageDropTimeout = 30 * time.Second

	// SaveConverterMemoryMax caps the transient systemd scope that runs the
	// jailed image-save converter outside the session's own unit.
	SaveConverterMemoryMax int64 = 512 << 20
	// SaveConverterMemoryLimit is the Go soft memory limit passed to the
	// converter inside that scope (75% of SaveConverterMemoryMax) so GC keeps
	// heap well below the hard cgroup ceiling.
	SaveConverterMemoryLimit int64 = 384 << 20

	minImageSaveDiskFree  int64 = 512 << 20
	imageSaveDiskOverhead int64 = 128 << 20
)

// SaveRoomSnapshot holds the host memory and disk readings inspected before an
// image save starts. Zero fields mean the host could not read that metric;
// ScanErr records any unreadable-session error during reservation scanning.
type SaveRoomSnapshot struct {
	SliceLimit   int64
	Reserved     int64
	MemAvailable int64
	DiskFree     int64
	ScanErr      error
}

// imageSaveRoomCheck is overridden in tests to exercise up-front refusals
// deterministically without depending on the test machine's free RAM or disk.
var imageSaveRoomCheck = CheckImageSaveRoom

// DefaultSaveRoomSnapshot gathers current memory room and free image-store disk
// space on this host.
func DefaultSaveRoomSnapshot(storeDir string) SaveRoomSnapshot {
	limit := admitMemoryLimit()
	var (
		reserved int64
		scanErr  error
	)
	if limit > 0 {
		reserved, _, scanErr = scanReservedSandboxFootprint(BootID(), "", time.Now().UTC())
	}
	if strings.TrimSpace(storeDir) == "" {
		storeDir = paths.ImagesDir()
	}
	return SaveRoomSnapshot{
		SliceLimit:   limit,
		Reserved:     reserved,
		MemAvailable: meminfoBytes("MemAvailable:"),
		DiskFree:     DiskFree(existingAncestor(storeDir)),
		ScanErr:      scanErr,
	}
}

// SaveDiskRequirement returns the minimum free disk space required on the image
// store filesystem to stage a saved image (ext4 + unpacked rootfs + overhead).
func SaveDiskRequirement(baseImageBytes int64) int64 {
	if baseImageBytes <= 0 {
		return minImageSaveDiskFree
	}
	return max(minImageSaveDiskFree, baseImageBytes*2+imageSaveDiskOverhead)
}

// CheckImageSaveRoom checks that the host has enough memory room for the
// converter scope and enough free disk space in storeDir before touching the
// session. On shortfall it returns an image_no_room proto.Error with a Try hint.
func CheckImageSaveRoom(storeDir string, baseImageBytes int64, hostLabel string) error {
	return CheckImageSaveRoomSnapshot(DefaultSaveRoomSnapshot(storeDir), SaveConverterMemoryMax, baseImageBytes, hostLabel)
}

// CheckImageSaveRoomSnapshot validates snap against needMem and baseImageBytes.
func CheckImageSaveRoomSnapshot(snap SaveRoomSnapshot, needMem, baseImageBytes int64, hostLabel string) error {
	hostLabel = strings.TrimSpace(hostLabel)
	if hostLabel == "" {
		hostLabel = "<host>"
	}
	if needMem <= 0 {
		needMem = SaveConverterMemoryMax
	}
	if snap.ScanErr != nil {
		return UserError(
			image.CodeNoRoom,
			fmt.Sprintf("cannot verify reserved session memory on %s: %v", hostLabel, snap.ScanErr),
			fmt.Sprintf("Run `%s host doctor %s` and try again.", brand.Name, imageSaveHostArg(hostLabel)),
		)
	}
	if snap.SliceLimit > 0 {
		sliceRoom := max(snap.SliceLimit-snap.Reserved, 0)
		if sliceRoom < needMem {
			return UserError(
				image.CodeNoRoom,
				fmt.Sprintf("this host has %s of memory room left for sessions, and saving an image needs %s", formatSaveBytes(sliceRoom), formatSaveBytes(needMem)),
				fmt.Sprintf("Stop another session on %s with `%s stop`, then save again.", hostLabel, brand.Name),
			)
		}
	}
	if snap.MemAvailable > 0 && snap.MemAvailable < needMem {
		return UserError(
			image.CodeNoRoom,
			fmt.Sprintf("this host has %s of available memory, and saving an image needs %s", formatSaveBytes(snap.MemAvailable), formatSaveBytes(needMem)),
			fmt.Sprintf("Free memory on %s or stop another session with `%s stop`, then save again.", hostLabel, brand.Name),
		)
	}
	needDisk := SaveDiskRequirement(baseImageBytes)
	if snap.DiskFree > 0 && snap.DiskFree < needDisk {
		return UserError(
			image.CodeNoRoom,
			fmt.Sprintf("this host has %s of free disk space for images, and saving this image needs %s", formatSaveBytes(snap.DiskFree), formatSaveBytes(needDisk)),
			fmt.Sprintf("Free disk space on %s or run `%s prune`, then save again.", hostLabel, brand.Name),
		)
	}
	return nil
}

// StoredImageSize returns the stored ext4 image size in bytes for the image
// referenced by m, or 0 if unknown.
func StoredImageSize(store *image.Store, m *Manifest) int64 {
	if store == nil || m == nil || m.Image == nil {
		return 0
	}
	for _, q := range []string{m.Image.PlatformDigest, m.Image.Digest} {
		if strings.TrimSpace(q) == "" {
			continue
		}
		if rec, _, err := store.Get(q); err == nil && rec.Size > 0 {
			return rec.Size
		}
	}
	return 0
}

func (b *bridge) handleImageSave(req proto.Request) {
	var a api.ImageSaveArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	defer clear(a.Secrets)

	m, err := checkImageSaveSession(a.ID)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	store := ImageStore()
	if err := imageSaveRoomCheck(store.Dir, StoredImageSize(store, m), manifestHostLabel(m)); err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	res, err := HolderRequest(m.ID, api.OpImageSave, a, bridgeImageSaveTimeout)
	b.reply(req.ID, res, imageSaveHolderError(m, err))
}

func (b *bridge) handleImageKeep(req proto.Request) {
	var a api.ImageKeepArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	m, err := checkImageSaveSession(a.ID)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	res, err := HolderRequest(m.ID, api.OpImageKeep, a, bridgeImageKeepTimeout)
	b.reply(req.ID, res, imageSaveHolderError(m, err))
}

func (b *bridge) handleImageDrop(req proto.Request) {
	var a api.ImageDropArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	if !validID(a.ID) {
		b.reply(req.ID, nil, UserError("not_found", "no session "+a.ID, "List sessions with `"+brand.Name+" ls`."))
		return
	}
	if alive(a.ID) {
		res, err := HolderRequest(a.ID, api.OpImageDrop, a, bridgeImageDropTimeout)
		b.reply(req.ID, res, imageProtoError(err))
		return
	}
	// If the session stopped between image.save and image.drop, still delete
	// the staged save so nothing stays behind.
	if err := ImageStore().DropSaved(a.SaveID); err != nil {
		b.reply(req.ID, nil, imageProtoError(err))
		return
	}
	b.reply(req.ID, api.OKResult{OK: true}, nil)
}

func checkImageSaveSession(id string) (*Manifest, error) {
	if !validID(id) {
		return nil, UserError("not_found", "no session "+id, "List sessions with `"+brand.Name+" ls`.")
	}
	m, err := LoadManifest(id)
	if err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions with `"+brand.Name+" ls`.")
	}
	label := manifestSessionLabel(m)
	hostLabel := manifestHostLabel(m)
	if m.Wall == nil || m.Wall.Level != api.LevelMicroVM {
		level := api.LevelNone
		if m.Wall != nil && m.Wall.Level != "" {
			level = m.Wall.Level
		}
		return nil, UserError(
			image.CodeWall,
			fmt.Sprintf("image save needs a microvm sandbox, and %s runs at %s", label, level),
			fmt.Sprintf("%s new %s --wall microvm, set it up there, then save.", brand.Name, imageSaveHostArg(hostLabel)),
		)
	}
	if !alive(m.ID) {
		return nil, UserError(
			"sandbox_stopped",
			label+" is stopped; start it before saving an image",
			fmt.Sprintf("%s resume %s", brand.Name, imageSaveCommandTarget(m)),
		)
	}
	return m, nil
}

func imageSaveHolderError(m *Manifest, err error) error {
	if err == nil {
		return nil
	}
	var pe *proto.Error
	if errors.As(err, &pe) {
		return pe
	}
	if isLostHolderLinkError(err) {
		target := imageSaveCommandTarget(m)
		return UserError(
			"sandbox_stopped",
			"the session stopped during the save",
			fmt.Sprintf("Check why with `%s show %s`, restart it with `%s resume %s`, then save again.",
				brand.Name, target, brand.Name, target),
		)
	}
	return imageProtoError(err)
}

func isLostHolderLinkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, os.ErrNotExist) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "holder did not answer") ||
		strings.Contains(msg, "reach the holder of session") ||
		strings.Contains(msg, "read a frame: EOF") ||
		strings.Contains(msg, "read a frame: unexpected EOF")
}

func manifestSessionLabel(m *Manifest) string {
	if m == nil {
		return "<session>"
	}
	if s := strings.TrimSpace(m.Name); s != "" {
		return s
	}
	return m.ID
}

func manifestHostLabel(m *Manifest) string {
	if m != nil {
		if s := strings.TrimSpace(m.HostName); s != "" {
			return s
		}
	}
	return "<host>"
}

func imageSaveHostArg(hostLabel string) string {
	if hostLabel == "<host>" {
		return hostLabel
	}
	return api.ShellQuote(api.CleanText(hostLabel, 120))
}

// imageSaveCommandTarget formats host/<id> for copy-pasteable CLI hints using
// the stable session ID and POSIX shell quoting (cli-spec §9.2, style.md).
func imageSaveCommandTarget(m *Manifest) string {
	hostLabel := manifestHostLabel(m)
	id := "<session>"
	if m != nil && strings.TrimSpace(m.ID) != "" {
		id = strings.TrimSpace(m.ID)
	}
	if hostLabel == "<host>" || id == "<session>" {
		return hostLabel + "/" + id
	}
	return api.ShellQuote(api.CleanText(hostLabel+"/"+id, 200))
}

func formatSaveBytes(n int64) string {
	if n >= gib {
		return gibText(n)
	}
	return fmt.Sprintf("%d MiB", max(n/mib, 0))
}
