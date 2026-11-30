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

func defaultEnsureWallRootfs(ctx context.Context, query string) (api.ImageRecord, string, error) {
	rec, rfDir, err := ImageStore().EnsureRootfs(ctx, image.PullRequest{
		Ref:  strings.TrimSpace(query),
		Arch: runtime.GOARCH,
	})
	if err != nil {
		if ie, ok := image.AsError(err); ok && ie.Code == image.CodeNotFound {
			return api.ImageRecord{}, "", UserError("image_missing", ie.Message, ie.Hint)
		}
		return api.ImageRecord{}, "", imageProtoError(err)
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
		if ie, ok := image.AsError(err); ok && ie.Code == image.CodeNotFound {
			return "", UserError("image_missing", ie.Message, ie.Hint)
		}
		return "", imageProtoError(err)
	}
	return rfDir, nil
}

// resolveInRootfs checks whether cmd exists as an executable inside rootfs
// (either as an absolute path or on the default in-image PATH) without
// following any symlink outside rootfs.
func resolveInRootfs(rootfs, cmd string) (string, bool) {
	if rootfs == "" || cmd == "" {
		return "", false
	}
	root, err := os.OpenRoot(rootfs)
	if err != nil {
		return "", false
	}
	defer root.Close()

	check := func(guestPath string) bool {
		rel := strings.TrimPrefix(path.Clean(guestPath), "/")
		if rel == "" || rel == "." {
			return false
		}
		fi, serr := root.Stat(rel)
		if serr != nil || fi.IsDir() {
			return false
		}
		return fi.Mode()&0o111 != 0
	}

	if strings.HasPrefix(cmd, "/") {
		clean := path.Clean(cmd)
		if check(clean) {
			return clean, true
		}
		return "", false
	}
	if strings.Contains(cmd, "/") {
		return "", false
	}
	for _, dir := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		cand := dir + "/" + cmd
		if check(cand) {
			return cand, true
		}
	}
	return "", false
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
		rec, _, err = store.Get(d)
	case q != "" && q != "default":
		rec, _, err = store.Get(q)
		if err != nil {
			if ie, ok := image.AsError(err); ok && ie.Code == image.CodeNotFound {
				rec, _, err = store.FindByRef(q, runtime.GOARCH)
			}
		}
	default:
		if dp, derr := image.DefaultForArch(runtime.GOARCH); derr == nil {
			if got, _, gerr := store.Get(dp.PlatformDigest); gerr == nil {
				rec = got
				break
			}
		}
		list, lerr := store.List()
		if lerr != nil {
			return api.ImageRecord{}, imageProtoError(lerr)
		}
		found := false
		for _, item := range list {
			if item.Arch == "" || item.Arch == runtime.GOARCH {
				rec = item
				found = true
				break
			}
		}
		if !found {
			return api.ImageRecord{}, UserError("image_missing", "no microvm root image is stored on this host", brand.Name+" image pull default <host>")
		}
	}
	if err != nil {
		return api.ImageRecord{}, imageProtoError(err)
	}
	if want := strings.TrimSpace(expectedRootHash); want != "" && !strings.EqualFold(strings.TrimSpace(rec.RootHash), want) {
		got := strings.TrimSpace(rec.RootHash)
		if got == "" {
			got = "none"
		}
		return api.ImageRecord{}, UserError(
			image.CodeRootMismatch,
			fmt.Sprintf("image %s has root hash %s on this host, expected %s", rec.Ref, got, want),
			fmt.Sprintf("Remove it with `%s image rm %s <host>` and save or pull it again.", brand.Name, rec.PlatformDigest),
		)
	}
	return rec, nil
}
