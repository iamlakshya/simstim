package client

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestDebugReadFileRejectsEmptyNonEOFChunksAndCapsIterations(t *testing.T) {
	// 1. Empty non-EOF chunk with advancing Next must fail immediately on the first RPC.
	var emptyCalls atomic.Int32
	connEmpty := dialStubBridgeConn(t, "box", []string{api.FeatureDebug}, func(req proto.Request) (any, *proto.Error) {
		if req.Op != api.OpDebugRead {
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op"}
		}
		var args api.DebugReadArgs
		_ = json.Unmarshal(req.Args, &args)
		emptyCalls.Add(1)
		return api.DebugChunk{Data: nil, Next: args.Offset + 1, EOF: false}, nil
	})
	if _, _, err := connEmpty.DebugReadFile(context.Background(), DebugFileInfo{Path: "debug.jsonl", Size: 1 << 20}, 1<<20); err == nil || !strings.Contains(err.Error(), "empty non-EOF chunk") {
		t.Fatalf("DebugReadFile empty chunk err = %v, want empty non-EOF chunk error", err)
	}
	if got := emptyCalls.Load(); got != 1 {
		t.Fatalf("DebugReadFile made %d RPC calls on empty non-EOF chunk, want 1", got)
	}

	// 2. Tiny 1-byte non-EOF chunks must hit the chunk-iteration cap before limit bytes.
	var tinyCalls atomic.Int32
	connTiny := dialStubBridgeConn(t, "box", []string{api.FeatureDebug}, func(req proto.Request) (any, *proto.Error) {
		var args api.DebugReadArgs
		_ = json.Unmarshal(req.Args, &args)
		tinyCalls.Add(1)
		return api.DebugChunk{Data: []byte("a"), Next: args.Offset + 1, EOF: false}, nil
	})
	if _, _, err := connTiny.DebugReadFile(context.Background(), DebugFileInfo{Path: "debug.jsonl", Size: 1 << 20}, 1<<20); err == nil || !strings.Contains(err.Error(), "too many debug chunks") {
		t.Fatalf("DebugReadFile tiny chunks err = %v, want too many debug chunks error", err)
	}
	if got := tinyCalls.Load(); got != 1024 {
		t.Fatalf("DebugReadFile tiny chunk calls = %d, want 1024", got)
	}
}
