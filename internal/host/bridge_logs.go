package host

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
)

const (
	maxSessionLogEntries   = 5000
	maxSessionLogFileBytes = 4 << 20
	maxSessionLogLineBytes = 64 << 10
)

type sessionLogSource struct {
	name  string
	path  string
	order int
}

type mergedLogRecord struct {
	entry    api.SessionLogEntry
	sortTime time.Time
	srcOrder int
	seq      int
}

// handleSessionLogs serves the non-streaming `logs` bridge op by reading and
// merging holder.log, supervisor.log and setup.log on the host, redacted with
// the same rules as debug bundles (DX 11, decision 0067). It never reads the
// agent's terminal output.
func (b *bridge) handleSessionLogs(req proto.Request) {
	args, m, since, err := parseSessionLogsRequest(req.Args)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	sources := sessionLogSources(m)
	secrets := sessionHostSecrets(m)
	defer redact.ClearRules(secrets)
	entries, _, err := readSessionLogEntries(sources, secrets, since, args.Limit)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	redactEntriesWithSupervisor(m, entries)
	b.reply(req.ID, api.SessionLogsResult{Session: m.ID, Entries: entries}, nil)
}

// serveSessionLogsWatch serves the streaming `logs.watch` bridge op over
// internal/link (KindEvents), emitting existing merged entries first and then
// streaming newly appended redacted lines as files change (DX 11, 0067).
func (b *bridge) serveSessionLogsWatch(req proto.Request, r *bufio.Reader, out io.Writer) bool {
	if err := CheckCaller(); err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	args, m, since, err := parseSessionLogsRequest(req.Args)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	sources := sessionLogSources(m)
	secrets := sessionHostSecrets(m)
	defer redact.ClearRules(secrets)
	entries, states, err := readSessionLogEntries(sources, secrets, since, args.Limit)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	redactEntriesWithSupervisor(m, entries)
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

	octx, ocancel := context.WithTimeout(context.Background(), 10*time.Second)
	st, err := cliLink.Open(octx, link.KindEvents, args)
	ocancel()
	if err != nil {
		return true
	}
	defer st.Close()

	for _, e := range entries {
		if err := writeSessionLogFrame(st, e); err != nil {
			return true
		}
	}
	if !args.Follow {
		_ = st.CloseWrite()
		return true
	}

	dirs := make([]string, 0, len(sources))
	for _, src := range sources {
		dir := filepath.Dir(src.path)
		_ = paths.EnsurePrivateDir(dir)
		dirs = append(dirs, dir)
	}
	b.streamSessionLogsFollow(cliLink, st, m, states, dirs, secrets, since)
	return true
}

func parseSessionLogsRequest(raw json.RawMessage) (args api.SessionLogsArgs, m *Manifest, since time.Time, err error) {
	if err := json.Unmarshal(raw, &args); err != nil {
		return args, nil, time.Time{}, UserError("bad_request", "the logs request is not valid JSON", "Update the client.")
	}
	if !validID(args.ID) {
		return args, nil, time.Time{}, UserError("not_found", "no session "+args.ID, "List sessions with ls.")
	}
	m, err = LoadManifest(args.ID)
	if err != nil {
		return args, nil, time.Time{}, UserError("not_found", "no session "+args.ID, "List sessions with ls.")
	}
	since, err = parsePolicyLogSince(args.Since, time.Now().UTC())
	if err != nil {
		return args, nil, time.Time{}, err
	}
	return args, m, since, nil
}

func sessionLogSources(m *Manifest) []sessionLogSource {
	supID := m.ID
	if m.SandboxOf != "" && validID(m.SandboxOf) {
		supID = m.SandboxOf
	}
	return []sessionLogSource{
		{name: api.LogSourceHolder, path: paths.HolderLog(m.ID), order: 0},
		{name: api.LogSourceSupervisor, path: paths.SupervisorLog(supID), order: 1},
		{name: api.LogSourceSetup, path: paths.SetupLog(m.ID), order: 2},
	}
}

type sessionLogTailState struct {
	src      sessionLogSource
	offset   int64
	inode    uint64
	lastTime time.Time
	partial  []byte
}

func readSessionLogEntries(sources []sessionLogSource, secrets []redact.Rule, since time.Time, limit int) ([]api.SessionLogEntry, []*sessionLogTailState, error) {
	if limit <= 0 || limit > maxSessionLogEntries {
		limit = maxSessionLogEntries
	}
	var merged []mergedLogRecord
	states := make([]*sessionLogTailState, 0, len(sources))
	for _, src := range sources {
		seq := 0
		var lastTime time.Time
		recs, lt, _, _, err := readSessionLogFile(src.path+".1", src, secrets, since, lastTime, &seq)
		if err != nil {
			return nil, nil, err
		}
		merged = append(merged, recs...)
		lastTime = lt

		recs, lt, offset, inode, err := readSessionLogFile(src.path, src, secrets, since, lastTime, &seq)
		if err != nil {
			return nil, nil, err
		}
		merged = append(merged, recs...)
		states = append(states, &sessionLogTailState{
			src:      src,
			offset:   offset,
			inode:    inode,
			lastTime: lt,
		})
	}
	sortMergedLogRecords(merged)
	if len(merged) > limit {
		merged = merged[len(merged)-limit:]
	}
	entries := make([]api.SessionLogEntry, len(merged))
	for i, r := range merged {
		entries[i] = r.entry
	}
	return entries, states, nil
}

func readSessionLogFile(path string, src sessionLogSource, secrets []redact.Rule, since, lastTime time.Time, seq *int) (recs []mergedLogRecord, outTime time.Time, offset int64, inode uint64, err error) {
	f, err := diag.OpenPlain(path)
	if err != nil {
		// Missing or non-regular files (such as supervisor.log on an unwalled
		// session or setup.log when no setup ran) contribute no entries.
		return nil, lastTime, 0, 0, nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, lastTime, 0, 0, fmt.Errorf("stat %s log: %w", src.name, err)
	}
	inode = fileInode(fi)
	fallbackTime := fi.ModTime().UTC()
	outTime = lastTime
	r := bufio.NewReaderSize(io.LimitReader(f, maxSessionLogFileBytes), 64<<10)
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] == '\n' {
				offset += int64(len(line))
			} else if rerr != nil {
				// Partial trailing line not finished yet; leave offset before it.
				break
			}
			if rec, nextTime, ok := decodeSessionLogLine(line, src, secrets, since, outTime, fallbackTime, seq); ok {
				recs = append(recs, rec)
				outTime = nextTime
			} else if !nextTime.IsZero() {
				outTime = nextTime
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, outTime, offset, inode, fmt.Errorf("read %s log: %w", src.name, rerr)
		}
	}
	return recs, outTime, offset, inode, nil
}

func decodeSessionLogLine(raw []byte, src sessionLogSource, secrets []redact.Rule, since, lastTime, fallbackTime time.Time, seq *int) (mergedLogRecord, time.Time, bool) {
	if len(raw) > maxSessionLogLineBytes {
		raw = raw[:maxSessionLogLineBytes]
	}
	redacted, _ := replaceSecrets(raw, secrets)
	entry, ts, ok := api.ParseSessionLogLine(src.name, string(redacted))
	if !ok {
		return mergedLogRecord{}, lastTime, false
	}
	sortTime := ts
	if sortTime.IsZero() {
		if !lastTime.IsZero() {
			sortTime = lastTime
		} else {
			sortTime = fallbackTime
		}
	}
	nextTime := lastTime
	if !ts.IsZero() {
		nextTime = ts
	}
	if !since.IsZero() && !sortTime.IsZero() && sortTime.Before(since) {
		return mergedLogRecord{}, nextTime, false
	}
	*seq++
	return mergedLogRecord{
		entry:    entry,
		sortTime: sortTime,
		srcOrder: src.order,
		seq:      *seq,
	}, nextTime, true
}

func sortMergedLogRecords(recs []mergedLogRecord) {
	slices.SortStableFunc(recs, func(a, b mergedLogRecord) int {
		if c := a.sortTime.Compare(b.sortTime); c != 0 {
			return c
		}
		if c := cmp.Compare(a.srcOrder, b.srcOrder); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})
}

func (b *bridge) streamSessionLogsFollow(cliLink *link.Session, st *link.Stream, m *Manifest, states []*sessionLogTailState, dirs []string, secrets []redact.Rule, since time.Time) {
	ctx, cancel := context.WithCancel(context.Background())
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
	drainAll := func() error {
		batch := make([]mergedLogRecord, 0, len(states))
		for _, state := range states {
			batch = append(batch, state.drain(secrets, since)...)
		}
		if len(batch) == 0 {
			return nil
		}
		sortMergedLogRecords(batch)
		entries := make([]api.SessionLogEntry, len(batch))
		for i, rec := range batch {
			entries[i] = rec.entry
		}
		redactEntriesWithSupervisor(m, entries)
		for _, e := range entries {
			if err := writeSessionLogFrame(st, e); err != nil {
				return err
			}
		}
		return nil
	}
	_ = watchLogDirs(ctx, dirs, drainAll)
}

func (s *sessionLogTailState) drain(secrets []redact.Rule, since time.Time) []mergedLogRecord {
	f, err := diag.OpenPlain(s.src.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	ino := fileInode(fi)
	if (s.inode != 0 && ino != 0 && ino != s.inode) || fi.Size() < s.offset {
		s.offset = 0
		s.inode = ino
		s.partial = nil
	}
	if fi.Size() == s.offset {
		return nil
	}
	if _, err := f.Seek(s.offset, io.SeekStart); err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSessionLogFileBytes))
	if err != nil && len(data) == 0 {
		return nil
	}
	s.offset += int64(len(data))
	s.inode = ino
	s.partial = append(s.partial, data...)

	fallbackTime := fi.ModTime().UTC()
	var recs []mergedLogRecord
	seq := 0
	for {
		idx := bytes.IndexByte(s.partial, '\n')
		if idx < 0 {
			if len(s.partial) > maxSessionLogLineBytes {
				s.partial = s.partial[:maxSessionLogLineBytes]
			}
			return recs
		}
		line := s.partial[:idx+1]
		s.partial = s.partial[idx+1:]
		if rec, nextTime, ok := decodeSessionLogLine(line, s.src, secrets, since, s.lastTime, fallbackTime, &seq); ok {
			recs = append(recs, rec)
			s.lastTime = nextTime
		} else if !nextTime.IsZero() {
			s.lastTime = nextTime
		}
	}
}

func writeSessionLogFrame(st *link.Stream, e api.SessionLogEntry) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode session log frame: %w", err)
	}
	if _, err := st.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("write session log frame: %w", err)
	}
	return nil
}

type logFieldSlot struct {
	entry int
	key   string
}

// redactEntriesWithSupervisor asks a running walled session's supervisor to
// redact entries against its in-memory session secrets without exposing raw
// secret values over the socket.
func redactEntriesWithSupervisor(m *Manifest, entries []api.SessionLogEntry) {
	if m == nil || !isWalled(m) || len(entries) == 0 {
		return
	}
	supID := m.ID
	if m.SandboxOf != "" && validID(m.SandboxOf) {
		supID = m.SandboxOf
	}
	if !alive(supID) {
		return
	}
	lines, slots := collectLogRedactionSlots(entries)
	const maxBatchLines = 256
	const maxBatchBytes = 256 << 10
	for start := 0; start < len(lines); {
		end := nextLogRedactBatchEnd(lines, start, maxBatchLines, maxBatchBytes)
		if !applySupervisorRedactionBatch(supID, entries, lines[start:end], slots[start:end]) {
			return
		}
		start = end
	}
}

func collectLogRedactionSlots(entries []api.SessionLogEntry) ([]string, []logFieldSlot) {
	var lines []string
	var slots []logFieldSlot
	for i := range entries {
		if entries[i].Message != "" {
			lines = append(lines, entries[i].Message)
			slots = append(slots, logFieldSlot{entry: i})
		}
		if len(entries[i].Fields) == 0 {
			continue
		}
		keys := make([]string, 0, len(entries[i].Fields))
		for k := range entries[i].Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := entries[i].Fields[k]; v != "" {
				lines = append(lines, v)
				slots = append(slots, logFieldSlot{entry: i, key: k})
			}
		}
	}
	return lines, slots
}

func nextLogRedactBatchEnd(lines []string, start, maxLines, maxBytes int) int {
	end, batchBytes := start, 0
	for end < len(lines) && end-start < maxLines {
		if end > start && batchBytes+len(lines[end]) > maxBytes {
			break
		}
		batchBytes += len(lines[end])
		end++
	}
	return end
}

func applySupervisorRedactionBatch(supID string, entries []api.SessionLogEntry, lines []string, slots []logFieldSlot) bool {
	raw, err := HolderRequest(supID, "redact", RedactRequest{Lines: lines}, 2*time.Second)
	if err != nil {
		return false
	}
	var rep RedactReply
	if json.Unmarshal(raw, &rep) != nil || len(rep.Lines) != len(slots) {
		return false
	}
	for i, redacted := range rep.Lines {
		slot := slots[i]
		if slot.key == "" {
			entries[slot.entry].Message = redacted
		} else {
			entries[slot.entry].Fields[slot.key] = redacted
		}
	}
	return true
}
