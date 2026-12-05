package api

import (
	"fmt"
	"strings"
	"time"
)

// FeatureRewind is the bridge and supervisor feature flag for microvm disk
// checkpoints and rewind (isolation spec 21.2).
const FeatureRewind = "rewind"

// Checkpoint defaults and limits (isolation spec 21.2, question 87).
const (
	// DefaultCheckpoints is the default number of disk checkpoints kept per
	// microvm sandbox when reflinks are supported. 0 turns checkpoints off.
	DefaultCheckpoints = 10
	// MaxCheckpoints caps sandbox.checkpoints to prevent unbounded disk metadata.
	MaxCheckpoints = 1000
	// CheckpointTimeFormat is the UTC filename stem used for each checkpoint
	// pair (<name>.disk and <name>.json).
	CheckpointTimeFormat = "20060102T150405.000Z"
)

// CheckCheckpoints validates a sandbox.checkpoints value (0 turns checkpoints
// off; 1..MaxCheckpoints keeps that many newest checkpoints).
func CheckCheckpoints(n int) error {
	if n < 0 || n > MaxCheckpoints {
		return fmt.Errorf("must be between 0 and %d, not %d", MaxCheckpoints, n)
	}
	return nil
}

// ValidCheckpointName reports whether name is a canonical UTC checkpoint stamp
// with no path separators or traversal characters.
func ValidCheckpointName(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return false
	}
	t, err := time.Parse(CheckpointTimeFormat, name)
	if err != nil {
		return false
	}
	return t.UTC().Format(CheckpointTimeFormat) == name
}

// CheckpointMeta describes one stored disk checkpoint of a microvm session
// (isolation spec 21.2, cli-spec 7.2).
type CheckpointMeta struct {
	Index     int               `json:"index,omitempty"`
	Name      string            `json:"name"`
	CreatedAt time.Time         `json:"created_at"`
	TurnNS    int64             `json:"turn_ns,omitempty"`
	Refs      map[string]string `json:"refs,omitempty"`
}

// CheckpointsArgs requests the checkpoint list of one microvm session
// (OpCheckpoints).
type CheckpointsArgs struct {
	ID string `json:"id"`
}

// CheckpointsResult is returned by OpCheckpoints. Checkpoints are ordered
// newest first with 1-based Index values.
type CheckpointsResult struct {
	ID          string            `json:"id"`
	Name        string            `json:"name,omitempty"`
	Checkpoints []CheckpointMeta  `json:"checkpoints"`
	CurrentRefs map[string]string `json:"current_refs,omitempty"`
	MaxKeep     int               `json:"max_keep,omitempty"`
	Paused      string            `json:"paused,omitempty"`
	OffReason   string            `json:"off_reason,omitempty"`
}

// RewindArgs asks the host to restore one microvm session to a stored disk
// checkpoint (OpRewind, isolation spec 21.2). Callers should pass Name (the
// immutable checkpoint stamp chosen before confirmation); Index (1-based) is
// also accepted for direct bridge callers.
type RewindArgs struct {
	ID      string            `json:"id"`
	Index   int               `json:"index,omitempty"`
	Name    string            `json:"name,omitempty"`
	Secrets map[string]Secret `json:"secrets,omitempty"`
}

// RewindResult is returned by OpRewind after the sandbox has cold-started on
// the restored disk checkpoint.
type RewindResult struct {
	ID         string      `json:"id"`
	Checkpoint string      `json:"checkpoint"`
	PreRewind  string      `json:"pre_rewind,omitempty"`
	Session    SessionInfo `json:"session"`
}
