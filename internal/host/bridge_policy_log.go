package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	maxPolicyLogEntries   = 5000
	maxPolicyLogFileBytes = 4 << 20
	maxPolicyLogLineBytes = 256 << 10
)

// handlePolicyLog serves the non-streaming `policy.log` bridge op by reading
// the session's trusted audit.jsonl directly on the host (isolation spec 9.1).
// It works on running, stopped and ended walled sessions alike.
func (b *bridge) handlePolicyLog(req proto.Request) {
	args, targetID, door, since, err := parsePolicyLogRequest(req.Args)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	entries, _, _, err := readPolicyLogEntries(paths.AuditLog(targetID), door, since, args.Limit)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	entries = trimEntriesToFrameBudget(entries, proto.MaxFrame-(128<<10))
	b.reply(req.ID, api.PolicyLogResult{Session: targetID, Entries: entries}, nil)
}

// servePolicyLogWatch serves the streaming `policy.log.watch` bridge op over
// internal/link (KindEvents), emitting existing matching audit entries first
// and then streaming new lines as they are appended to audit.jsonl (spec 9.1).
func (b *bridge) servePolicyLogWatch(ctx context.Context, req proto.Request, r *bufio.Reader, out io.Writer) bool {
	if err := CheckCaller(); err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	args, targetID, door, since, err := parsePolicyLogRequest(req.Args)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	logPath := paths.AuditLog(targetID)
	entries, startOffset, startInode, err := readPolicyLogEntries(logPath, door, since, args.Limit)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}

	tail := &boundedFileTailer{
		path:          logPath,
		offset:        startOffset,
		inode:         startInode,
		maxChunkBytes: maxPolicyLogFileBytes,
		maxLineBytes:  maxPolicyLogLineBytes,
	}
	emitSnapshot := func(st *link.Stream) error {
		for _, e := range entries {
			line, merr := json.Marshal(e)
			if merr != nil {
				continue
			}
			if _, werr := st.Write(append(line, '\n')); werr != nil {
				return werr
			}
		}
		return nil
	}
	onChange := func(st *link.Stream) error {
		return tail.drain(func(raw []byte, oversized bool, _ os.FileInfo) error {
			if oversized {
				return nil
			}
			e, ok := decodePolicyLogLine(bytes.TrimSpace(raw), door, since)
			if !ok {
				return nil
			}
			outLine, merr := json.Marshal(e)
			if merr != nil {
				return nil
			}
			_, werr := st.Write(append(outLine, '\n'))
			return werr
		})
	}
	return b.serveBridgeLinkStream(
		ctx,
		req.ID,
		args,
		r,
		out,
		emitSnapshot,
		args.Follow,
		[]string{filepath.Dir(logPath)},
		onChange,
	)
}

func parsePolicyLogRequest(raw json.RawMessage) (args api.PolicyLogArgs, targetID, door string, since time.Time, err error) {
	if err := json.Unmarshal(raw, &args); err != nil {
		return args, "", "", time.Time{}, UserError("bad_request", "the policy.log request is not valid JSON", "Update the client.")
	}
	if !validID(args.ID) {
		return args, "", "", time.Time{}, UserError("not_found", "no session "+args.ID, "List sessions with ls.")
	}
	m, err := LoadManifest(args.ID)
	if err != nil {
		return args, "", "", time.Time{}, UserError("not_found", "no session "+args.ID, "List sessions with ls.")
	}
	targetID = m.ID
	if m.SandboxOf != "" {
		primary, perr := LoadManifest(m.SandboxOf)
		if perr != nil {
			return args, "", "", time.Time{}, UserError("not_found", "no sandbox session "+m.SandboxOf, "List sessions with ls.")
		}
		m = primary
		targetID = primary.ID
	}
	if !isWalled(m) {
		return args, "", "", time.Time{}, UserError("bad_request", "policy log applies only to walled sessions", "Start a walled session with --wall process or --wall gvisor.")
	}
	door = strings.ToLower(strings.TrimSpace(args.Door))
	if door != "" && !api.ValidPolicyLogDoor(door) {
		return args, "", "", time.Time{}, UserError("bad_value",
			fmt.Sprintf("unknown policy log door %q", args.Door),
			"Use one of: "+strings.Join(api.PolicyLogDoors(), ", ")+".")
	}
	since, err = parsePolicyLogSince(args.Since, time.Now().UTC())
	if err != nil {
		return args, "", "", time.Time{}, err
	}
	return args, targetID, door, since, nil
}

func parsePolicyLogSince(raw string, now time.Time) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(-d), nil
	}
	return time.Time{}, UserError("bad_value",
		fmt.Sprintf("since %q is not a valid duration or timestamp", raw),
		"Pass a duration such as 30m or 2h, or an RFC 3339 timestamp.")
}

func readPolicyLogEntries(logPath, door string, since time.Time, limit int) ([]api.PolicyLogEntry, int64, uint64, error) {
	if limit <= 0 || limit > maxPolicyLogEntries {
		limit = maxPolicyLogEntries
	}
	f, err := diag.OpenPlain(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []api.PolicyLogEntry{}, 0, 0, nil
		}
		return nil, 0, 0, fmt.Errorf("read audit log: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, 0, fmt.Errorf("stat audit log: %w", err)
	}
	inode := fileInode(fi)
	var offset int64
	if fi.Size() > maxPolicyLogFileBytes {
		offset = fi.Size() - maxPolicyLogFileBytes
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, 0, 0, fmt.Errorf("seek audit log: %w", err)
		}
	}
	r := bufio.NewReaderSize(io.LimitReader(f, maxPolicyLogFileBytes), 64<<10)
	if offset > 0 {
		// Discard the partial first line after seeking into the tail window.
		_, complete, _, rawLen, rerr := readBoundedLine(r, maxPolicyLogLineBytes)
		if !complete {
			return []api.PolicyLogEntry{}, offset, inode, nil
		}
		offset += rawLen
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return []api.PolicyLogEntry{}, offset, inode, nil
			}
			return nil, 0, 0, fmt.Errorf("scan audit log: %w", rerr)
		}
	}

	ring := make([]api.PolicyLogEntry, 0, min(limit, 128))
	head := 0
	wrapped := false
	for {
		line, complete, oversized, rawLen, rerr := readBoundedLine(r, maxPolicyLogLineBytes)
		if rawLen > 0 {
			if !complete {
				// Partial trailing line not finished yet; leave offset before it.
				break
			}
			offset += rawLen
			if !oversized {
				if e, ok := decodePolicyLogLine(bytes.TrimSpace(line), door, since); ok {
					if len(ring) < limit {
						ring = append(ring, e)
					} else {
						ring[head] = e
						head = (head + 1) % limit
						wrapped = true
					}
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, 0, 0, fmt.Errorf("scan audit log: %w", rerr)
		}
	}
	if !wrapped {
		return ring, offset, inode, nil
	}
	entries := make([]api.PolicyLogEntry, 0, limit)
	entries = append(entries, ring[head:]...)
	entries = append(entries, ring[:head]...)
	return entries, offset, inode, nil
}

func decodePolicyLogLine(line []byte, door string, since time.Time) (api.PolicyLogEntry, bool) {
	if len(line) == 0 {
		return api.PolicyLogEntry{}, false
	}
	var e api.PolicyLogEntry
	if err := json.Unmarshal(line, &e); err != nil || e.Event == "" {
		return api.PolicyLogEntry{}, false
	}
	e.Door = api.PolicyLogEntryDoor(e)
	if door != "" && !strings.EqualFold(e.Door, door) {
		return api.PolicyLogEntry{}, false
	}
	if !since.IsZero() && e.Time != "" {
		if t, err := time.Parse(time.RFC3339Nano, e.Time); err == nil && t.Before(since) {
			return api.PolicyLogEntry{}, false
		}
	}
	return e, true
}
