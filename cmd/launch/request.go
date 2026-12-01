package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

const (
	// maxRequestBytes is the hard cap on the single JSON request line read on
	// stdin (isolation spec 21.9: at most 64 KiB).
	maxRequestBytes = 64 << 10

	maxMetaBytes   = 64 << 10
	maxSigBytes    = 16 << 10
	maxBinaryBytes = 128 << 20
	maxStoreBytes  = 32 << 30
	maxKeepDigests = 4096

	minCPUs       = 1
	maxCPUs       = 64
	minMemoryMiB  = 128
	maxMemoryMiB  = 1048576
	minDiskMaxGiB = 1
	maxDiskMaxGiB = 16384
)

const (
	opUpdate  = "update"
	opStore   = "store"
	opPrepare = "prepare"
	opStart   = "start"
	opKill    = "kill"
	opCopy    = "copy"
	opDestroy = "destroy"
	opPrune   = "prune"
	opSlots   = "slots"
)

type parsedRequest struct {
	Op      string
	Update  updateRequest
	Store   storeRequest
	Prepare sessionRequest
	Start   startRequest
	Kill    sessionRequest
	Copy    copyRequest
	Destroy sessionRequest
	Prune   pruneRequest
}

type updateRequest struct {
	Op       string `json:"op"`
	MetaSize int64  `json:"meta_size"`
	SigSize  int64  `json:"sig_size"`
	Size     int64  `json:"size"`
}

type storeRequest struct {
	Op     string `json:"op"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type startRequest struct {
	Op              string `json:"op"`
	Session         string `json:"session"`
	Driver          string `json:"driver"`
	VMM             string `json:"vmm"`
	Kernel          string `json:"kernel"`
	Tools           string `json:"tools"`
	Image           string `json:"image"`
	Agents          string `json:"agents"`
	ToolsRootHash   string `json:"tools_root_hash"`
	ToolsDataBlocks uint64 `json:"tools_data_blocks"`
	ImageRootHash   string `json:"image_root_hash"`
	ImageDataBlocks uint64 `json:"image_data_blocks"`
	CPUs            int    `json:"cpus"`
	MemoryMiB       int64  `json:"memory_mib"`
	DiskMaxGiB      int64  `json:"disk_max_gib"`
}

type sessionRequest struct {
	Op      string `json:"op"`
	Session string `json:"session"`
}

type copyRequest struct {
	Op   string `json:"op"`
	From string `json:"from"`
	To   string `json:"to"`
}

type pruneRequest struct {
	Op   string   `json:"op"`
	Keep []string `json:"keep"`
}

type slotsRequest struct {
	Op string `json:"op"`
}

// readRequestLine reads one newline-terminated (or EOF-terminated) JSON line
// bounded strictly to maxRequestBytes without consuming payload bytes that
// follow the newline.
func readRequestLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxRequestBytes+1 {
			return nil, errors.New("request exceeds 64 KiB limit")
		}
		buf = append(buf, frag...)
		if err == nil {
			// Drop the trailing '\n' (not counted against the 64 KiB JSON payload).
			buf = buf[:len(buf)-1]
			break
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(buf) > maxRequestBytes {
				return nil, errors.New("request exceeds 64 KiB limit")
			}
			continue
		}
		return nil, fmt.Errorf("read request: %w", err)
	}
	if len(buf) > maxRequestBytes {
		return nil, errors.New("request exceeds 64 KiB limit")
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return nil, errors.New("empty request")
	}
	if bytes.IndexByte(buf, 0) >= 0 {
		return nil, errors.New("request contains NUL byte")
	}
	return buf, nil
}

func decodeStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid request JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request contains trailing data")
	}
	return nil
}

func peekOp(raw []byte) (string, error) {
	if err := launch.RejectDuplicateJSONObjectKeys(raw); err != nil {
		return "", fmt.Errorf("invalid request JSON: %w", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", fmt.Errorf("invalid request JSON: %w", err)
	}
	rawOp, ok := obj["op"]
	if !ok {
		return "", errors.New("missing op")
	}
	var op string
	if err := json.Unmarshal(rawOp, &op); err != nil || op == "" {
		return "", errors.New("invalid op")
	}
	return op, nil
}

// parseRequest validates one bounded JSON request against isolation spec 21.9.
func parseRequest(raw []byte) (parsedRequest, error) {
	if len(raw) == 0 {
		return parsedRequest{}, errors.New("empty request")
	}
	if len(raw) > maxRequestBytes {
		return parsedRequest{}, errors.New("request exceeds 64 KiB limit")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return parsedRequest{}, errors.New("request contains NUL byte")
	}
	op, err := peekOp(raw)
	if err != nil {
		return parsedRequest{}, err
	}
	switch op {
	case opUpdate:
		return parseUpdateRequest(raw)
	case opStore:
		return parseStoreRequest(raw)
	case opStart:
		return parseStartRequest(raw)
	case opPrepare, opKill, opDestroy:
		return parseSessionRequest(op, raw)
	case opCopy:
		return parseCopyRequest(raw)
	case opPrune:
		return parsePruneRequest(raw)
	case opSlots:
		var r slotsRequest
		if err := decodeStrict(raw, &r); err != nil {
			return parsedRequest{}, err
		}
		return parsedRequest{Op: opSlots}, nil
	default:
		return parsedRequest{}, fmt.Errorf("unknown op %q", op)
	}
}

func parseUpdateRequest(raw []byte) (parsedRequest, error) {
	var r updateRequest
	if err := decodeStrict(raw, &r); err != nil {
		return parsedRequest{}, err
	}
	if r.MetaSize <= 0 || r.MetaSize > maxMetaBytes {
		return parsedRequest{}, fmt.Errorf("meta_size must be between 1 and %d", maxMetaBytes)
	}
	if r.SigSize <= 0 || r.SigSize > maxSigBytes {
		return parsedRequest{}, fmt.Errorf("sig_size must be between 1 and %d", maxSigBytes)
	}
	if r.Size <= 0 || r.Size > maxBinaryBytes {
		return parsedRequest{}, fmt.Errorf("size must be between 1 and %d", maxBinaryBytes)
	}
	return parsedRequest{Op: opUpdate, Update: r}, nil
}

func parseStoreRequest(raw []byte) (parsedRequest, error) {
	var r storeRequest
	if err := decodeStrict(raw, &r); err != nil {
		return parsedRequest{}, err
	}
	if !launch.IsLowerSHA256Hex(r.SHA256) {
		return parsedRequest{}, errors.New("sha256 must be 64 lower-case hex characters")
	}
	if r.Size <= 0 || r.Size > maxStoreBytes {
		return parsedRequest{}, fmt.Errorf("size must be between 1 and %d", maxStoreBytes)
	}
	return parsedRequest{Op: opStore, Store: r}, nil
}

func parseStartRequest(raw []byte) (parsedRequest, error) {
	var r startRequest
	if err := decodeStrict(raw, &r); err != nil {
		return parsedRequest{}, err
	}
	if !api.ValidSessionID(r.Session) {
		return parsedRequest{}, errors.New("invalid session id")
	}
	switch r.Driver {
	case "chv", "firecracker", "nitro":
	default:
		return parsedRequest{}, fmt.Errorf("unsupported driver %q", r.Driver)
	}
	digests := []struct {
		name string
		val  string
	}{
		{"vmm", r.VMM},
		{"kernel", r.Kernel},
		{"tools", r.Tools},
		{"image", r.Image},
		{"agents", r.Agents},
		{"tools_root_hash", r.ToolsRootHash},
		{"image_root_hash", r.ImageRootHash},
	}
	for _, d := range digests {
		if !launch.IsLowerSHA256Hex(d.val) {
			return parsedRequest{}, fmt.Errorf("%s must be 64 lower-case hex characters", d.name)
		}
	}
	if r.ToolsDataBlocks == 0 || r.ImageDataBlocks == 0 {
		return parsedRequest{}, errors.New("data block counts must be positive")
	}
	if r.CPUs < minCPUs || r.CPUs > maxCPUs {
		return parsedRequest{}, fmt.Errorf("cpus must be between %d and %d", minCPUs, maxCPUs)
	}
	if r.MemoryMiB < minMemoryMiB || r.MemoryMiB > maxMemoryMiB {
		return parsedRequest{}, fmt.Errorf("memory_mib must be between %d and %d", minMemoryMiB, maxMemoryMiB)
	}
	if r.DiskMaxGiB < minDiskMaxGiB || r.DiskMaxGiB > maxDiskMaxGiB {
		return parsedRequest{}, fmt.Errorf("disk_max_gib must be between %d and %d", minDiskMaxGiB, maxDiskMaxGiB)
	}
	return parsedRequest{Op: opStart, Start: r}, nil
}

func parseSessionRequest(op string, raw []byte) (parsedRequest, error) {
	var r sessionRequest
	if err := decodeStrict(raw, &r); err != nil {
		return parsedRequest{}, err
	}
	if !api.ValidSessionID(r.Session) {
		return parsedRequest{}, errors.New("invalid session id")
	}
	switch op {
	case opPrepare:
		return parsedRequest{Op: opPrepare, Prepare: r}, nil
	case opKill:
		return parsedRequest{Op: opKill, Kill: r}, nil
	default:
		return parsedRequest{Op: opDestroy, Destroy: r}, nil
	}
}

func parseCopyRequest(raw []byte) (parsedRequest, error) {
	var r copyRequest
	if err := decodeStrict(raw, &r); err != nil {
		return parsedRequest{}, err
	}
	if !validCopyRef(r.From) {
		return parsedRequest{}, errors.New("invalid from reference")
	}
	if !validCopyRef(r.To) {
		return parsedRequest{}, errors.New("invalid to reference")
	}
	if r.From == r.To {
		return parsedRequest{}, errors.New("from and to must differ")
	}
	return parsedRequest{Op: opCopy, Copy: r}, nil
}

// validCopyRef checks that ref is either a session ID or
// "<session>/checkpoints/<timestamp>" using the canonical UTC checkpoint
// layout (isolation spec 21.2, 21.9).
func validCopyRef(ref string) bool {
	if api.ValidSessionID(ref) {
		return true
	}
	sess, rest, ok := strings.Cut(ref, "/checkpoints/")
	if !ok {
		return false
	}
	return api.ValidSessionID(sess) && api.ValidCheckpointName(rest)
}

func parsePruneRequest(raw []byte) (parsedRequest, error) {
	var r pruneRequest
	if err := decodeStrict(raw, &r); err != nil {
		return parsedRequest{}, err
	}
	if len(r.Keep) > maxKeepDigests {
		return parsedRequest{}, fmt.Errorf("keep exceeds %d digests", maxKeepDigests)
	}
	for _, d := range r.Keep {
		if !launch.IsLowerSHA256Hex(d) {
			return parsedRequest{}, errors.New("keep entries must be 64 lower-case hex characters")
		}
	}
	return parsedRequest{Op: opPrune, Prune: r}, nil
}
