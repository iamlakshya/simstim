package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func (b *bridge) handleImages(ctx context.Context, req proto.Request) bool {
	switch req.Op {
	case api.OpImageLs:
		list, err := ListImages()
		b.reply(req.ID, list, imageProtoError(err))
	case api.OpImagePull:
		var a api.ImagePullArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		rec, err := PullImage(ctx, a)
		b.reply(req.ID, rec, imageProtoError(err))
	case api.OpImageRm:
		var a api.ImageRemoveArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		rec, err := RemoveImage(a.Digest) //nolint:contextcheck // RemoveImage uses bounded place.lock wait
		b.reply(req.ID, rec, imageProtoError(err))
	case api.OpImageAgents:
		rec, err := BuildAgentsDisk(ctx)
		b.reply(req.ID, rec, imageProtoError(err))
	case api.OpImageAgentsEnsure:
		rec, _, err := EnsureAgentsDisk(ctx)
		b.reply(req.ID, rec, imageProtoError(err))
	case api.OpImageSave:
		b.handleImageSave(req) //nolint:contextcheck // image save manages its own bounded deadlines
	case api.OpImageKeep:
		b.handleImageKeep(req) //nolint:contextcheck // image keep manages its own bounded deadlines
	case api.OpImageDrop:
		b.handleImageDrop(req) //nolint:contextcheck // image drop manages its own bounded deadlines
	default:
		return false
	}
	return true
}

func imageProtoError(err error) error {
	if err == nil {
		return nil
	}
	if ie, ok := image.AsError(err); ok {
		return UserError(ie.Code, ie.Message, ie.Hint)
	}
	return err
}

// ImageStore opens this host's content-addressed image store.
func ImageStore() *image.Store {
	return image.NewStore(paths.ImagesDir())
}

// ListImages returns every converted session image stored on this host.
func ListImages() ([]api.ImageRecord, error) {
	list, err := ImageStore().List()
	if err != nil {
		return nil, imageProtoError(err)
	}
	if list == nil {
		return []api.ImageRecord{}, nil
	}
	return list, nil
}

// PullImage fetches a pinned OCI image by digest (with anonymous registry
// access on the host), flattens it with go-containerregistry, and converts it
// into the host's store.
func PullImage(ctx context.Context, a api.ImagePullArgs) (api.ImageRecord, error) {
	arch := a.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	rec, err := ImageStore().Pull(ctx, image.PullRequest{
		Ref:              a.Ref,
		Digest:           a.Digest,
		Arch:             arch,
		ExpectedRootHash: a.ExpectedRootHash,
	})
	return rec, imageProtoError(err)
}

// RemoveImage deletes one stored image unless a non-deleted session still uses
// it. Reference scanning and deletion are serialised with sandbox admission
// under lockPlace, and session-enumeration errors fail closed.
func RemoveImage(digest string) (api.ImageRecord, error) {
	unlock, err := lockPlace()
	if err != nil {
		return api.ImageRecord{}, err
	}
	defer unlock()
	manifests, err := loadAllSessionManifests()
	if err != nil {
		return api.ImageRecord{}, UserError("sessions_unreadable",
			"cannot verify which sessions use this image: "+err.Error(),
			"Check permissions and manifests under "+homeRel(paths.SessionsDir(), "")+", then try again.")
	}
	rec, err := ImageStore().Remove(digest, func(r api.ImageRecord) string {
		return sessionUsingImageIn(manifests, r)
	})
	return rec, imageProtoError(err)
}

// BuildAgentsDisk builds the read-only agents disk (EROFS via mkfs.erofs, or
// pure-Go ext4 via tar2ext4 when erofs-utils is absent) from the verified
// pinned agent releases cached in the host artefact store (decision 0061).
func BuildAgentsDisk(ctx context.Context) (api.AgentsDiskRecord, error) {
	return BuildAgentsDiskFor(ctx)
}

// BuildAgentsDiskFor ensures each named pinned agent is verified in the
// artefact store and rebuilds the read-only agents disk from all cached pinned
// agents for this architecture.
func BuildAgentsDiskFor(ctx context.Context, ensureKinds ...string) (api.AgentsDiskRecord, error) {
	sources, err := PinnedAgentSources(ctx, runtime.GOARCH, ensureKinds...)
	if err != nil {
		return api.AgentsDiskRecord{}, err
	}
	if len(sources) == 0 {
		return api.AgentsDiskRecord{}, UserError(
			"no_agents",
			"no pinned agent releases are cached on this host yet",
			"Start a walled session with a pinned agent (such as claude or codex) to fetch and verify it first.",
		)
	}
	rec, err := ImageStore().BuildAgentsDisk(ctx, sources, hostAgentsDiskOptions())
	return rec, imageProtoError(err)
}

// PruneImages removes unreferenced, expired images and old agents disks from
// the host store. Reference collection and pruning are serialised with sandbox
// admission under lockPlace, and session-enumeration errors fail closed.
func PruneImages() ([]string, error) {
	unlock, err := lockPlace()
	if err != nil {
		return nil, err
	}
	defer unlock()
	imgs, agentDisks, err := sessionImageRefs()
	if err != nil {
		return nil, fmt.Errorf("read session image references before prune: %w", err)
	}
	return ImageStore().Prune(image.PruneKeep{
		SessionImages: imgs,
		DefaultImages: image.DefaultPinnedHexes(),
		SessionAgents: agentDisks,
	})
}

func loadAllSessionManifests() ([]*Manifest, error) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read sessions directory: %w", err)
	}
	manifests := make([]*Manifest, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		m, lerr := LoadManifest(e.Name())
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read session %s manifest: %w", e.Name(), lerr)
		}
		manifests = append(manifests, m)
	}
	return manifests, nil
}

func sessionUsingImageIn(manifests []*Manifest, rec api.ImageRecord) string {
	for _, m := range manifests {
		if m == nil || m.Image == nil {
			continue
		}
		if sameDigest(m.Image.PlatformDigest, rec.PlatformDigest) ||
			sameDigest(m.Image.Digest, rec.PlatformDigest) ||
			sameDigest(m.Image.Digest, rec.Digest) {
			if m.Name != "" {
				return m.Name
			}
			return m.ID
		}
	}
	return ""
}

func sessionImageRefs() (images, agentDisks []string, err error) {
	manifests, err := loadAllSessionManifests()
	if err != nil {
		return nil, nil, err
	}
	for _, m := range manifests {
		if m.Image != nil {
			if m.Image.PlatformDigest != "" {
				images = append(images, m.Image.PlatformDigest)
			}
			if m.Image.Digest != "" {
				images = append(images, m.Image.Digest)
			}
		}
		if m.Agents != "" {
			agentDisks = append(agentDisks, m.Agents)
		}
	}
	return images, agentDisks, nil
}

func sameDigest(a, b string) bool {
	na := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "sha256:"))
	nb := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(b), "sha256:"))
	return na != "" && na == nb
}
