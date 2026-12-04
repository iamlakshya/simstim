package alerts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// HostLimit is the most events one host sends in a minute, across all its sessions.
const HostLimit = 20

// lockWait is the longest a holder waits for the shared files.
const lockWait = 2 * time.Second

const (
	maxLimiterBytes = 64 << 10
	maxLogReadBytes = 4 << 20
)

// Limiter caps how many events a whole host sends.
type Limiter interface {
	// Allow reports whether one more event may go out at now, and counts it if so.
	Allow(now time.Time) bool
}

// FileLimiter counts recent events in a file every holder on the host shares,
// under a lock. If the file cannot be used, it lets events through: an alert
// matters more than the noise limit.
type FileLimiter struct {
	Path   string
	Max    int
	Window time.Duration
}

// NewFileLimiter returns a limiter of HostLimit events a minute, counted in path.
func NewFileLimiter(path string) *FileLimiter {
	return &FileLimiter{Path: path, Max: HostLimit, Window: time.Minute}
}

// Allow implements Limiter.
func (l *FileLimiter) Allow(now time.Time) bool {
	ok := true
	ctx, cancel := context.WithTimeout(context.Background(), lockWait)
	defer cancel()
	err := withLock(ctx, l.Path, func(f *os.File) error {
		data, err := io.ReadAll(io.LimitReader(f, maxLimiterBytes))
		if err != nil {
			return fmt.Errorf("read %s: %w", l.Path, err)
		}
		var keep []string
		for _, line := range strings.Fields(string(data)) {
			ns, err := strconv.ParseInt(line, 10, 64)
			if err == nil && now.Sub(time.Unix(0, ns)) < l.Window {
				keep = append(keep, line)
			}
		}
		if len(keep) >= l.Max {
			ok = false
		} else {
			keep = append(keep, strconv.FormatInt(now.UnixNano(), 10))
		}
		if err := f.Truncate(0); err != nil {
			return fmt.Errorf("rewrite %s: %w", l.Path, err)
		}
		if _, err := f.WriteAt([]byte(strings.Join(keep, "\n")+"\n"), 0); err != nil {
			return fmt.Errorf("rewrite %s: %w", l.Path, err)
		}
		return nil
	})
	return ok || err != nil
}

// DeliveryLog is the log of deliveries on a host, one JSON object a line,
// shared by every holder. It turns over to Path+".1" at Max bytes.
type DeliveryLog struct {
	Path string
	Lock string // the file locked while the log is written
	Max  int64
}

// DefaultLogMax is the size at which the delivery log turns over.
const DefaultLogMax = 1 << 20

// Append adds one entry.
func (l *DeliveryLog) Append(e api.AlertLogEntry) error {
	return l.AppendContext(context.Background(), e)
}

// AppendContext adds one entry, bounded by ctx as well as lockWait.
func (l *DeliveryLog) AppendContext(ctx context.Context, e api.AlertLogEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode log entry: %w", err)
	}
	line = append(line, '\n')
	lockCtx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	return withLock(lockCtx, l.Lock, func(*os.File) error {
		limit := l.Max
		if limit <= 0 {
			limit = DefaultLogMax
		}
		if st, err := os.Stat(l.Path); err == nil && st.Size()+int64(len(line)) > limit {
			if err := os.Rename(l.Path, l.Path+".1"); err != nil {
				return fmt.Errorf("turn over %s: %w", l.Path, err)
			}
		}
		f, err := os.OpenFile(l.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return fmt.Errorf("open %s: %w", l.Path, err)
		}
		_, err = f.Write(line)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	})
}

// Tail returns the newest n entries, oldest first. When Lock is set and its
// directory exists, both generations are captured under the same lock Append
// uses so rotation cannot duplicate or drop entries.
func (l *DeliveryLog) Tail(n int) ([]api.AlertLogEntry, error) {
	if n <= 0 {
		return nil, nil
	}
	capBytes := max(l.Max*2, maxLogReadBytes)
	var curRaw, oldRaw []byte
	readBoth := func() error {
		var err error
		curRaw, err = readBoundedLogBytes(l.Path, capBytes)
		if err != nil {
			return err
		}
		oldRaw, err = readBoundedLogBytes(l.Path+".1", capBytes)
		return err
	}
	if l.Lock != "" && dirExists(filepath.Dir(l.Lock)) {
		ctx, cancel := context.WithTimeout(context.Background(), lockWait)
		defer cancel()
		if err := withLock(ctx, l.Lock, func(*os.File) error { return readBoth() }); err != nil {
			return nil, err
		}
	} else if err := readBoth(); err != nil {
		return nil, err
	}
	out, err := parseLog(l.Path, curRaw)
	if err != nil {
		return nil, err
	}
	if len(out) < n {
		old, err := parseLog(l.Path+".1", oldRaw)
		if err != nil {
			return nil, err
		}
		out = append(old, out...)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out, nil
}

func dirExists(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && st.IsDir()
}

func readBoundedLogBytes(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("read %s: file exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func readLog(path string) ([]api.AlertLogEntry, error) {
	data, err := readBoundedLogBytes(path, maxLogReadBytes)
	if err != nil {
		return nil, err
	}
	return parseLog(path, data)
}

func parseLog(path string, data []byte) ([]api.AlertLogEntry, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var out []api.AlertLogEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e api.AlertLogEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return out, nil
}
