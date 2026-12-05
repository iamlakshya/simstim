package schema

import "time"

// ImageRecord is one converted OCI or saved session image returned by
// `image ls --json`, `image pull --json` and `image rm --json`.
type ImageRecord struct {
	V              int       `json:"v" jsonschema:"Schema version number (1)."`
	Ref            string    `json:"ref" jsonschema:"OCI or saved image reference."`
	Digest         string    `json:"digest" jsonschema:"Pinned manifest list, image or saved rootfs.img digest."`
	PlatformDigest string    `json:"platform_digest" jsonschema:"Resolved platform manifest or saved rootfs.img digest."`
	Arch           string    `json:"arch" jsonschema:"Target CPU architecture."`
	RootHash       string    `json:"root_hash" jsonschema:"dm-verity root hash."`
	DataBlocks     uint64    `json:"data_blocks" jsonschema:"Number of dm-verity data blocks."`
	Size           int64     `json:"size" jsonschema:"Image size in bytes."`
	ConvertedAt    time.Time `json:"converted_at" jsonschema:"UTC timestamp when the image was converted."`
	UsedAt         time.Time `json:"used_at" jsonschema:"UTC timestamp when the image was last used."`
	Saved          bool      `json:"saved,omitempty" jsonschema:"Whether the image was created by image save on this host."`
	MadeOn         string    `json:"made_on,omitempty" jsonschema:"Host name where a saved image was made (host-scoped)."`
	DroppedPins    []string  `json:"dropped_pins,omitempty" jsonschema:"Saved image pin references dropped from images.lock by image rm."`
}

// ImageSaveFlagged describes one path in the guest's changes list flagged by
// review.toml during image save.
type ImageSaveFlagged struct {
	Path     string `json:"path" jsonschema:"Absolute path inside the saved image."`
	Category string `json:"category" jsonschema:"Review rule category (for example shell, git, path, systemd, cron, loader or setuid)."`
	Reason   string `json:"reason" jsonschema:"Why this path was flagged for review."`
}

// ImageSaveSkipped describes one path omitted from a saved image and why.
type ImageSaveSkipped struct {
	Path   string `json:"path" jsonschema:"Absolute path omitted from the saved image."`
	Reason string `json:"reason" jsonschema:"Why this path was omitted."`
}

// ImageSaveResult is returned by `image save --json`.
type ImageSaveResult struct {
	V              int                `json:"v" jsonschema:"Schema version number (1)."`
	Ref            string             `json:"ref" jsonschema:"Saved image name."`
	Host           string             `json:"host" jsonschema:"Host where the saved image lives."`
	Session        string             `json:"session" jsonschema:"Source session ID."`
	Digest         string             `json:"digest" jsonschema:"SHA-256 digest of the saved rootfs.img."`
	PlatformDigest string             `json:"platform_digest" jsonschema:"SHA-256 digest of the saved rootfs.img."`
	Arch           string             `json:"arch" jsonschema:"Target CPU architecture."`
	RootHash       string             `json:"root_hash" jsonschema:"dm-verity root hash."`
	DataBlocks     uint64             `json:"data_blocks" jsonschema:"Number of dm-verity data blocks."`
	Size           int64              `json:"size" jsonschema:"Saved image size in bytes."`
	Flagged        []ImageSaveFlagged `json:"flagged,omitempty" jsonschema:"Changed paths flagged by review.toml."`
	Skipped        []ImageSaveSkipped `json:"skipped,omitempty" jsonschema:"Paths omitted from the saved image."`
}
