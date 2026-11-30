package api

import "time"

// FeatureImageSave is the bridge and supervisor feature for image.save,
// image.keep and image.drop (isolation spec 10.5, 21.3).
const FeatureImageSave = "image.save"

// ImageRecord describes one converted OCI or saved session image in the host's
// store.
type ImageRecord struct {
	Ref            string    `json:"ref"`
	Digest         string    `json:"digest"`
	PlatformDigest string    `json:"platform_digest"`
	Arch           string    `json:"arch"`
	RootHash       string    `json:"root_hash"`
	DataBlocks     uint64    `json:"data_blocks"`
	Size           int64     `json:"size"`
	ConvertedAt    time.Time `json:"converted_at"`
	UsedAt         time.Time `json:"used_at"`
	Saved          bool      `json:"saved,omitempty"`
}

// ImagePullArgs asks a host to fetch and convert one OCI image by digest.
type ImagePullArgs struct {
	Ref              string `json:"ref"`
	Digest           string `json:"digest"`
	Arch             string `json:"arch,omitempty"`
	ExpectedRootHash string `json:"expected_root_hash,omitempty"`
}

// ImageRemoveArgs asks a host to remove one stored image by digest or prefix.
type ImageRemoveArgs struct {
	Digest string `json:"digest"`
}

// ImageSaveArgs asks a running microvm session's supervisor to stage a saved
// image under images/incoming/ (isolation spec 10.4, 21.3). Secrets live in
// memory only and are cleared immediately after scanning.
type ImageSaveArgs struct {
	ID      string            `json:"id"`
	Ref     string            `json:"ref"`
	Secrets map[string]Secret `json:"secrets,omitempty"`
}

// ImageSaveFlagged describes one path in the guest's changes list flagged by
// internal/image/review.toml during image save (isolation spec 21.3 step 6).
type ImageSaveFlagged struct {
	Path     string `json:"path"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
}

// ImageSaveSkipped describes one path omitted from a saved image and why
// (isolation spec 21.3 step 4).
type ImageSaveSkipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// ImageSaveResult is returned by image.save with the staged save ID, image
// size in bytes, flagged changes for user review and omitted paths.
type ImageSaveResult struct {
	SaveID  string             `json:"save_id"`
	Ref     string             `json:"ref"`
	Size    int64              `json:"size"`
	Flagged []ImageSaveFlagged `json:"flagged,omitempty"`
	Skipped []ImageSaveSkipped `json:"skipped,omitempty"`
}

// ImageKeepArgs promotes a staged image save into the host's image store
// (isolation spec 10.4, 21.3 step 9).
type ImageKeepArgs struct {
	ID     string `json:"id"`
	SaveID string `json:"save_id"`
}

// ImageDropArgs deletes a staged image save without keeping it
// (isolation spec 10.4, 21.3 step 9).
type ImageDropArgs struct {
	ID     string `json:"id"`
	SaveID string `json:"save_id"`
}

// AgentsDiskRecord describes the host's read-only agents disk (EROFS or ext4).
type AgentsDiskRecord struct {
	Digest       string    `json:"digest"`
	Path         string    `json:"path"`
	Format       string    `json:"format,omitempty"`
	SourceDigest string    `json:"source_digest,omitempty"`
	Size         int64     `json:"size"`
	Agents       []string  `json:"agents"`
	BuiltAt      time.Time `json:"built_at"`
}
