package client

import (
	"context"
	"io"
)

// Streams holds the standard I/O streams used when internal/client runs
// interactive local subprocesses (keychain/secret commands, interactive sudo
// over ssh -t, OpenSSH host-key prompts and interactive SSH stderr). Callers
// inject Streams via WithStreams so internal/client never reads or writes
// process-global os.Std* directly (decision 0066).
type Streams struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
	// Interactive reports whether In and Err are attached to interactive
	// terminals, allowing local subprocesses (such as sudo) to prompt.
	Interactive bool
}

type streamsKey struct{}

// WithStreams returns a copy of ctx carrying s for local subprocess I/O.
func WithStreams(ctx context.Context, s Streams) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, streamsKey{}, s)
}

// StreamsFrom returns the Streams attached to ctx, defaulting nil Out and Err
// writers to io.Discard so callers never panic or touch process-global stdio.
func StreamsFrom(ctx context.Context) Streams {
	var s Streams
	if ctx != nil {
		if v, ok := ctx.Value(streamsKey{}).(Streams); ok {
			s = v
		}
	}
	if s.Out == nil {
		s.Out = io.Discard
	}
	if s.Err == nil {
		s.Err = io.Discard
	}
	return s
}

// SeedProgressKind classifies one typed progress notice emitted while bundling
// a repository or mirroring a laptop folder.
type SeedProgressKind string

const (
	// SeedProgressUntracked reports non-ignored untracked files included in a
	// dirty seed bundle or mirrored git repository.
	SeedProgressUntracked SeedProgressKind = "untracked"
	// SeedProgressLeftOnLaptop reports private files omitted from a mirrored
	// folder so they remain on the laptop.
	SeedProgressLeftOnLaptop SeedProgressKind = "left_on_laptop"
)

// SeedProgress carries one typed progress update from PrepareSeeds or
// PrepareMirrorFolder(WithOptions) so callers render it in their own surface
// without internal/client writing human prose directly (decision 0066).
type SeedProgress struct {
	Kind  SeedProgressKind
	Repo  string
	Files []string
}

// SeedProgressFunc receives typed progress notices during seed and mirror
// preparation. A nil callback ignores notices.
type SeedProgressFunc func(SeedProgress)

func emitSeedProgress(fn SeedProgressFunc, ev SeedProgress) {
	if fn != nil {
		fn(ev)
	}
}
