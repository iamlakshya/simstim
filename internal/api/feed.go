package api

import "time"

// FeedDocument is the compact OSV malicious-package feed (MAL-* records)
// shipped with each release and updated via `host upgrade --feed` (spec 7.11).
type FeedDocument struct {
	Source      string       `json:"source,omitempty"`
	Licence     string       `json:"licence,omitempty"`
	GeneratedAt time.Time    `json:"generated_at,omitempty"`
	Records     []FeedRecord `json:"records"`
}

// FeedRecord describes one OSV MAL-* entry for a single ecosystem and package.
type FeedRecord struct {
	ID          string   `json:"id"`
	Ecosystem   string   `json:"ecosystem"`
	Package     string   `json:"package"`
	Versions    []string `json:"versions,omitempty"`
	AllVersions bool     `json:"all_versions,omitempty"`
}

// FeedInstallArgs is the request payload for the host bridge op `feed.install`
// (spec 7.11). Part names a file uploaded into artefacts/incoming/.
type FeedInstallArgs struct {
	Part   string `json:"part"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Count  int    `json:"count,omitempty"`
}

// FeedInstallResult is the response of `feed.install`.
type FeedInstallResult struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Count  int    `json:"count"`
	Path   string `json:"path"`
}
