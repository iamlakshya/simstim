package host

import (
	"context"
	"fmt"
	"os"
	"path"
	"runtime"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
)

// ensureWallRootfs resolves and unpacks the session's pinned image into the
// host's content-addressed read-only rootfs cache. Tests may replace it.
var ensureWallRootfs = defaultEnsureWallRootfs

const maxRootfsSymlinkHops = 40

func imageMissingOrProtoError(err error) error {
	if ie, ok := image.AsError(err); ok && ie.Code == image.CodeNotFound {
		return UserError("image_missing", ie.Message, ie.Hint)
	}
	return imageProtoError(err)
}

func verifyExpectedRootHash(rec api.ImageRecord, expected string) error {
	want := strings.TrimSpace(expected)
	if want == "" || strings.EqualFold(strings.TrimSpace(rec.RootHash), want) {
		return nil
	}
	got := strings.TrimSpace(rec.RootHash)
	if got == "" {
		got = "none"
	}
	target := strings.TrimSpace(rec.PlatformDigest)
	if target == "" {
		target = strings.TrimSpace(rec.Digest)
	}
	if target == "" {
		target = "<digest>"
	} else {
		target = api.ShellQuote(target)
	}
	return UserError(
		image.CodeRootMismatch,
		fmt.Sprintf("image %s has root hash %s on this host, expected %s", rec.Ref, got, want),
		fmt.Sprintf("Remove it with %s image rm %s <host> and save or pull it again.", brand.Name, target),
	)
}

func defaultEnsureWallRootfs(ctx context.Context, query string) (api.ImageRecord, string, error) {
	rec, rfDir, err := ImageStore().EnsureRootfs(ctx, image.PullRequest{
		Ref:  strings.TrimSpace(query),
		Arch: runtime.GOARCH,
	})
	if err != nil {
		return api.ImageRecord{}, "", imageMissingOrProtoError(err)
	}
	return rec, rfDir, nil
}

// ResolveWallRootfs returns the verified read-only unpacked rootfs directory
// recorded on m for process and gVisor walls (decision 0061). It fails closed
// when the manifest has no image or the cached rootfs is missing or mismatched.
func ResolveWallRootfs(m *Manifest) (string, error) {
	id := ""
	if m != nil {
		id = m.ID
	}
	if m == nil || m.Image == nil {
		return "", UserError(
			"image_missing",
			"session "+id+" has no pinned image recorded in its manifest",
			"Start a new session after pulling the default image with "+brand.Name+" image pull default <host>.",
		)
	}
	query := strings.TrimSpace(m.Image.PlatformDigest)
	if query == "" {
		query = strings.TrimSpace(m.Image.Digest)
	}
	_, rfDir, err := ImageStore().VerifiedRootfs(query, m.Image.RootHash)
	if err != nil {
		return "", imageMissingOrProtoError(err)
	}
	return rfDir, nil
}

// resolveInRootfs checks whether cmd exists as an executable inside rootfs
// (either as an absolute path or on the default in-image PATH) without
// following any symlink outside rootfs. Absolute symlink targets inside the
// unpacked rootfs (such as Debian's update-alternatives links) are resolved
// relative to rootfs.
func resolveInRootfs(rootfs, cmd string) (string, bool) {
	if rootfs == "" || cmd == "" {
		return "", false
	}
	root, err := os.OpenRoot(rootfs)
	if err != nil {
		return "", false
	}
	defer root.Close()

	if strings.HasPrefix(cmd, "/") {
		clean := path.Clean(cmd)
		if rootfsExecutable(root, clean) {
			return clean, true
		}
		return "", false
	}
	if strings.Contains(cmd, "/") {
		return "", false
	}
	for _, dir := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		cand := dir + "/" + cmd
		if rootfsExecutable(root, cand) {
			return cand, true
		}
	}
	return "", false
}

func rootfsExecutable(root *os.Root, guestPath string) bool {
	pending := splitGuestPath(guestPath)
	if len(pending) == 0 {
		return false
	}
	var resolved []string
	hops := 0
	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(resolved) == 0 {
				return false
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		cand := path.Join(append(resolved, comp)...)
		fi, err := root.Lstat(cand)
		if err != nil {
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxRootfsSymlinkHops {
				return false
			}
			target, rerr := root.Readlink(cand)
			if rerr != nil || target == "" {
				return false
			}
			if strings.HasPrefix(target, "/") {
				resolved = nil
			}
			targetComps := splitGuestPath(target)
			next := make([]string, 0, len(targetComps)+len(pending))
			next = append(next, targetComps...)
			next = append(next, pending...)
			pending = next
			continue
		}
		resolved = append(resolved, comp)
		if len(pending) == 0 {
			return fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
		}
		if !fi.IsDir() {
			return false
		}
	}
	return false
}

func splitGuestPath(p string) []string {
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func resolveMicroVMImage(query string) (api.ImageRecord, error) {
	return resolveMicroVMImagePinned(query, "", "")
}

func resolveMicroVMImagePinned(ref, digest, expectedRootHash string) (api.ImageRecord, error) {
	store := ImageStore()
	d := strings.TrimSpace(digest)
	q := strings.TrimSpace(ref)

	var (
		rec api.ImageRecord
		err error
	)
	switch {
	case d != "":
		rec, _, err = store.Find(d, runtime.GOARCH)
	case q != "" && q != "default":
		rec, _, err = store.Find(q, runtime.GOARCH)
	default:
		dp, derr := image.DefaultForArch(runtime.GOARCH)
		if derr != nil {
			return api.ImageRecord{}, imageMissingOrProtoError(derr)
		}
		rec, _, err = store.Get(dp.PlatformDigest)
		if err != nil {
			if ie, ok := image.AsError(err); ok && ie.Code == image.CodeNotFound {
				return api.ImageRecord{}, UserError(
					"image_missing",
					fmt.Sprintf("default microvm root image for %s is not stored on this host", runtime.GOARCH),
					brand.Name+" image pull default <host>",
				)
			}
			return api.ImageRecord{}, imageProtoError(err)
		}
	}
	if err != nil {
		return api.ImageRecord{}, imageMissingOrProtoError(err)
	}
	if err := verifyExpectedRootHash(rec, expectedRootHash); err != nil {
		return api.ImageRecord{}, err
	}
	return rec, nil
}
