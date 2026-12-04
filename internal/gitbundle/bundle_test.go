package gitbundle

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestCommitsAheadDistinguishesNotAncestorFromErrors(t *testing.T) {
	// 1. base missing in repo (rev-parse --verify --quiet exit 1) -> not ancestor, counts commits on head.
	opsMissingBase := Ops{
		Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if args[0] == "rev-parse" {
				return "", 1, errors.New("exit status 1")
			}
			if args[0] == "rev-list" && args[2] == "head-oid" {
				return "5", 0, nil
			}
			return "", 1, errors.New("unexpected args")
		},
	}
	n, isAnc, err := CommitsAhead(context.Background(), opsMissingBase, "/repo", "laptop-only-base", "head-oid")
	if err != nil || isAnc || n != 5 {
		t.Fatalf("CommitsAhead(missing base exit 1) = (%d, %v, %v), want (5, false, nil)", n, isAnc, err)
	}

	// 2. rev-parse exit 128 (corrupt or non-repo) -> real git error propagated.
	opsRevParseErr := Ops{
		Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if args[0] == "rev-parse" {
				return "", 128, errors.New("fatal: not a git repository")
			}
			t.Fatalf("unexpected command %v after rev-parse exit 128", args)
			return "", 0, nil
		},
	}
	if _, _, err := CommitsAhead(context.Background(), opsRevParseErr, "/repo", "base-oid", "head-oid"); err == nil {
		t.Fatal("CommitsAhead(rev-parse exit 128) succeeded, want error")
	}

	// 3. base exists, merge-base exit 1 -> not ancestor, counts commits on head.
	opsNotAnc := Ops{
		Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if args[0] == "rev-parse" {
				return "base-oid", 0, nil
			}
			if args[0] == "merge-base" {
				return "", 1, errors.New("exit status 1")
			}
			if args[0] == "rev-list" && args[2] == "head-oid" {
				return "7", 0, nil
			}
			return "", 1, errors.New("unexpected args")
		},
	}
	n, isAnc, err = CommitsAhead(context.Background(), opsNotAnc, "/repo", "base-oid", "head-oid")
	if err != nil || isAnc || n != 7 {
		t.Fatalf("CommitsAhead(exit 1) = (%d, %v, %v), want (7, false, nil)", n, isAnc, err)
	}

	// 4. base exists, merge-base exit 128 -> real git error propagated.
	opsCorrupt := Ops{
		Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if args[0] == "rev-parse" {
				return "base-oid", 0, nil
			}
			if args[0] == "merge-base" {
				return "", 128, errors.New("fatal: corrupt object")
			}
			t.Fatalf("rev-list should not run after merge-base exit 128")
			return "", 0, nil
		},
	}
	if _, _, err := CommitsAhead(context.Background(), opsCorrupt, "/repo", "base-oid", "head-oid"); err == nil {
		t.Fatal("CommitsAhead(exit 128) succeeded, want error")
	}

	// 5. rev-list --count error is propagated instead of converted to 0.
	opsCountFail := Ops{
		Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if args[0] == "rev-parse" || args[0] == "merge-base" {
				return "", 0, nil
			}
			return "", 128, errors.New("fatal: bad revision")
		},
	}
	if _, _, err := CommitsAhead(context.Background(), opsCountFail, "/repo", "base-oid", "head-oid"); err == nil {
		t.Fatal("CommitsAhead(rev-list error) succeeded, want error")
	}
}

func TestCreateSnapshotRefCleanupUsesUncancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var cleanupCtxErr error
	var createdRef, deletedRef string
	ops := Ops{
		Run: func(callCtx context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if args[0] == "update-ref" && args[1] == "-d" {
				cleanupCtxErr = callCtx.Err()
				deletedRef = args[2]
				return "", 0, nil
			}
			if args[0] == "update-ref" {
				createdRef = args[1]
				return "", 0, nil
			}
			return "", 0, nil
		},
	}
	ref, cleanup, err := CreateSnapshotRef(ctx, ops, "/repo", "deadbeef")
	if err != nil {
		t.Fatalf("CreateSnapshotRef: %v", err)
	}
	if !strings.Contains(ref, "/pull-snap-") || createdRef != ref {
		t.Fatalf("ref = %q createdRef = %q", ref, createdRef)
	}
	cancel()
	if cerr := cleanup(); cerr != nil {
		t.Fatalf("cleanup: %v", cerr)
	}
	if cleanupCtxErr != nil {
		t.Fatalf("cleanup received cancelled context: %v", cleanupCtxErr)
	}
	if deletedRef != ref {
		t.Fatalf("deletedRef = %q, want %q", deletedRef, ref)
	}
}

func TestCreateSnapshotRefPropagatesCleanupError(t *testing.T) {
	ops := Ops{
		Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
			if len(args) >= 2 && args[0] == "update-ref" && args[1] == "-d" {
				return "cannot lock ref", 128, errors.New("exit status 128")
			}
			return "", 0, nil
		},
	}
	ref, cleanup, err := CreateSnapshotRef(context.Background(), ops, "/repo", "deadbeef")
	if err != nil {
		t.Fatalf("CreateSnapshotRef: %v", err)
	}
	cerr := cleanup()
	if cerr == nil || !strings.Contains(cerr.Error(), ref) || !strings.Contains(cerr.Error(), "cannot lock ref") {
		t.Fatalf("cleanup() = %v, want error naming %q and git detail", cerr, ref)
	}
}

func TestLimitedCancelWriterStopsAtLimit(t *testing.T) {
	var dst bytes.Buffer
	exceeded := 0
	lw := &LimitedCancelWriter{
		W:        &dst,
		Limit:    10,
		OnExceed: func() { exceeded++ },
	}
	if n, err := lw.Write([]byte("123456")); err != nil || n != 6 {
		t.Fatalf("first write = (%d, %v), want (6, nil)", n, err)
	}
	if _, err := lw.Write([]byte("78901")); !errors.Is(err, ErrTooBig) {
		t.Fatalf("overflow write = %v, want ErrTooBig", err)
	}
	if !lw.IsExceeded() || exceeded != 1 || lw.BytesWritten() != 6 || dst.Len() != 6 {
		t.Fatalf("state after overflow: exceeded=%v calls=%d written=%d buf=%d",
			lw.IsExceeded(), exceeded, lw.BytesWritten(), dst.Len())
	}
}

func TestSnapshotDirtyTreeRecognizesSHA256EmptyTree(t *testing.T) {
	for _, tc := range []struct {
		name string
		oid  string
	}{
		{name: "sha1", oid: api.EmptyTreeOIDSHA1},
		{name: "sha256", oid: api.EmptyTreeOIDSHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := Ops{
				NewTempIndex: func() (string, func(), error) {
					return "/tmp/fake-idx", func() {}, nil
				},
				Run: func(_ context.Context, _ string, _ []string, args ...string) (string, int, error) {
					switch args[0] {
					case "add":
						return "", 0, nil
					case "write-tree":
						return tc.oid, 0, nil
					default:
						t.Fatalf("unexpected git command %v on empty unborn repo", args)
						return "", 1, errors.New("unexpected")
					}
				},
			}
			oid, hasDirty, err := SnapshotDirtyTree(context.Background(), ops, "/repo", "", true)
			if err != nil || oid != "" || hasDirty {
				t.Fatalf("SnapshotDirtyTree(%s empty) = (%q, %v, %v), want (\"\", false, nil)", tc.name, oid, hasDirty, err)
			}
		})
	}
}
