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
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const maxPolicyLogEntries = 5000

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
	if err := b.w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true}); err != nil {
		return true
	}

	conn := newBridgeStdioConn(r, out)
	cliLink := link.New(conn, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	defer cliLink.Close()

	octx, ocancel := context.WithTimeout(ctx, 10*time.Second)
	st, err := cliLink.Open(octx, link.KindEvents, args)
	ocancel()
	if err != nil {
		return true
	}
	defer st.Close()

	for _, e := range entries {
		line, merr := json.Marshal(e)
		if merr != nil {
			continue
		}
		if _, werr := st.Write(append(line, '\n')); werr != nil {
			return true
		}
	}
	if !args.Follow {
		_ = st.CloseWrite()
		return true
	}

	_ = paths.EnsurePrivateDir(filepath.Dir(logPath))
	b.streamPolicyLogFollow(ctx, cliLink, st, logPath, door, since, startOffset, startInode)
	return true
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
	f, err := os.Open(logPath)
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
	var offset int64
	entries := make([]api.PolicyLogEntry, 0)
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] == '\n' {
				offset += int64(len(line))
			} else if rerr != nil {
				// Partial trailing line not finished yet; leave offset before it.
				break
			}
			if e, ok := decodePolicyLogLine(bytes.TrimSpace(line), door, since); ok {
				entries = append(entries, e)
				if len(entries) > limit {
					entries = entries[len(entries)-limit:]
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
	return entries, offset, fileInode(fi), nil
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

type policyLogTailer struct {
	st      *link.Stream
	logPath string
	door    string
	since   time.Time
	offset  int64
	inode   uint64
	partial []byte
}

func (b *bridge) streamPolicyLogFollow(parentCtx context.Context, cliLink *link.Session, st *link.Stream, logPath, door string, since time.Time, offset int64, inode uint64) {
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	go func() {
		<-cliLink.Done()
		cancel()
	}()
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := st.Read(buf); err != nil {
				cancel()
				return
			}
		}
	}()
	tail := &policyLogTailer{
		st:      st,
		logPath: logPath,
		door:    door,
		since:   since,
		offset:  offset,
		inode:   inode,
	}
	_ = watchEventsFile(ctx, logPath, tail.drain)
}

func (t *policyLogTailer) drain() error {
	fi, err := os.Stat(t.logPath)
	if err != nil {
		return nil
	}
	ino := fileInode(fi)
	if (t.inode != 0 && ino != 0 && ino != t.inode) || fi.Size() < t.offset {
		t.offset = 0
		t.inode = ino
		t.partial = nil
	}
	if fi.Size() == t.offset {
		return nil
	}
	f, err := os.Open(t.logPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil
	}
	data, err := io.ReadAll(f)
	if err != nil && len(data) == 0 {
		return nil
	}
	t.offset += int64(len(data))
	t.inode = ino
	t.partial = append(t.partial, data...)
	for {
		idx := bytes.IndexByte(t.partial, '\n')
		if idx < 0 {
			return nil
		}
		line := bytes.TrimSpace(t.partial[:idx])
		t.partial = t.partial[idx+1:]
		e, ok := decodePolicyLogLine(line, t.door, t.since)
		if !ok {
			continue
		}
		out, merr := json.Marshal(e)
		if merr != nil {
			continue
		}
		if _, werr := t.st.Write(append(out, '\n')); werr != nil {
			return werr
		}
	}
}
