package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBridgeOpsTableWellFormed(t *testing.T) {
	ops := BridgeOps()
	if len(ops) == 0 {
		t.Fatal("BridgeOps() returned an empty table")
	}

	seen := make(map[string]bool, len(ops))
	var streamingCount, sessionCount int
	for _, spec := range ops {
		if spec.Op == "" {
			t.Fatal("BridgeOps() contains an empty op name")
		}
		if spec.Op != strings.TrimSpace(spec.Op) || strings.ToLower(spec.Op) != spec.Op {
			t.Errorf("op name %q must be trimmed lowercase", spec.Op)
		}
		if seen[spec.Op] {
			t.Errorf("duplicate bridge op %q in BridgeOps()", spec.Op)
		}
		seen[spec.Op] = true

		got, ok := LookupBridgeOp(spec.Op)
		if !ok {
			t.Errorf("LookupBridgeOp(%q) = false, want true", spec.Op)
		}
		if got.Op != spec.Op || got.Feature != spec.Feature || got.Streaming != spec.Streaming || got.SessionOp != spec.SessionOp {
			t.Errorf("LookupBridgeOp(%q) = %+v, want %+v", spec.Op, got, spec)
		}
		if IsStreamingBridgeOp(spec.Op) != spec.Streaming {
			t.Errorf("IsStreamingBridgeOp(%q) = %v, want %v", spec.Op, IsStreamingBridgeOp(spec.Op), spec.Streaming)
		}
		if IsSessionBridgeOp(spec.Op) != spec.SessionOp {
			t.Errorf("IsSessionBridgeOp(%q) = %v, want %v", spec.Op, IsSessionBridgeOp(spec.Op), spec.SessionOp)
		}
		if spec.Streaming {
			streamingCount++
		}
		if spec.SessionOp {
			sessionCount++
		}
		if spec.Args != nil {
			if _, err := json.Marshal(spec.Args); err != nil {
				t.Errorf("op %q Args (%T) failed to JSON marshal: %v", spec.Op, spec.Args, err)
			}
		}
		if spec.Result != nil {
			if _, err := json.Marshal(spec.Result); err != nil {
				t.Errorf("op %q Result (%T) failed to JSON marshal: %v", spec.Op, spec.Result, err)
			}
		}
	}

	if streamingCount == 0 {
		t.Error("expected streaming ops in BridgeOps()")
	}
	if sessionCount == 0 {
		t.Error("expected session-scoped ops in BridgeOps()")
	}
	if _, ok := LookupBridgeOp("no.such.op"); ok {
		t.Error("LookupBridgeOp(unknown) = true, want false")
	}
	if IsStreamingBridgeOp("no.such.op") {
		t.Error("IsStreamingBridgeOp(unknown) = true, want false")
	}
	if IsSessionBridgeOp("no.such.op") {
		t.Error("IsSessionBridgeOp(unknown) = true, want false")
	}
	for _, op := range []string{
		OpPorts, OpArm, OpHostPurge,
		OpDebugStart, OpDebugStop, OpDebugProfile, OpDebugSave, OpDebugCollect, OpDebugRead,
	} {
		if !IsSessionBridgeOp(op) {
			t.Errorf("IsSessionBridgeOp(%q) = false, want true", op)
		}
	}

	// Mutating the slice returned by BridgeOps must not affect subsequent calls.
	orig := ops[0].Op
	ops[0].Op = "mutated"
	if again := BridgeOps(); again[0].Op != orig {
		t.Fatalf("BridgeOps() returned mutable backing slice: got %q, want %q", again[0].Op, orig)
	}
}

func TestDeleteArgsWireFormat(t *testing.T) {
	raw, err := json.Marshal(DeleteArgs{ID: "abcd1234"})
	if err != nil {
		t.Fatalf("marshal unnamed DeleteArgs: %v", err)
	}
	if string(raw) != `{"id":"abcd1234"}` {
		t.Errorf("unnamed DeleteArgs JSON = %s, want {\"id\":\"abcd1234\"}", raw)
	}
	var decoded DeleteArgs
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal unnamed DeleteArgs: %v", err)
	}
	if decoded.ID != "abcd1234" || decoded.Name != nil {
		t.Errorf("unnamed DeleteArgs decoded = %+v, want Name == nil", decoded)
	}

	empty := ""
	rawEmpty, err := json.Marshal(DeleteArgs{ID: "abcd1234", Name: &empty})
	if err != nil {
		t.Fatalf("marshal empty-name DeleteArgs: %v", err)
	}
	if string(rawEmpty) != `{"id":"abcd1234","name":""}` {
		t.Errorf("empty-name DeleteArgs JSON = %s, want {\"id\":\"abcd1234\",\"name\":\"\"}", rawEmpty)
	}
	var decodedEmpty DeleteArgs
	if err := json.Unmarshal(rawEmpty, &decodedEmpty); err != nil {
		t.Fatalf("unmarshal empty-name DeleteArgs: %v", err)
	}
	if decodedEmpty.Name == nil || *decodedEmpty.Name != "" {
		t.Errorf("empty-name DeleteArgs decoded Name = %v, want pointer to empty string", decodedEmpty.Name)
	}
}

func TestBridgeArgTypesWireRoundTrip(t *testing.T) {
	b, err := json.Marshal(SandboxProbeArgs{})
	if err != nil {
		t.Fatalf("marshal empty SandboxProbeArgs: %v", err)
	}
	if string(b) != `{}` {
		t.Errorf("empty SandboxProbeArgs = %s, want {}", b)
	}

	armIn := ArmArgs{ID: "abcd1234", Secrets: map[string]Secret{"TOKEN": "secret-val"}}
	b, err = json.Marshal(armIn)
	if err != nil {
		t.Fatalf("marshal ArmArgs: %v", err)
	}
	var armOut ArmArgs
	if err := json.Unmarshal(b, &armOut); err != nil {
		t.Fatalf("unmarshal ArmArgs: %v", err)
	}
	if armOut.ID != armIn.ID || armOut.Secrets["TOKEN"] != "secret-val" {
		t.Errorf("ArmArgs round-trip = %+v", armOut)
	}

	peekIn := PeekResult{Data: []byte("hi"), Start: 42, Cols: 80, Rows: 24}
	b, err = json.Marshal(peekIn)
	if err != nil {
		t.Fatalf("marshal PeekResult: %v", err)
	}
	var peekOut PeekResult
	if err := json.Unmarshal(b, &peekOut); err != nil {
		t.Fatalf("unmarshal PeekResult: %v", err)
	}
	if string(peekOut.Data) != "hi" || peekOut.Start != 42 || peekOut.Cols != 80 || peekOut.Rows != 24 {
		t.Errorf("PeekResult round-trip = %+v", peekOut)
	}

	okRaw, err := json.Marshal(OKResult{OK: true})
	if err != nil {
		t.Fatalf("marshal OKResult: %v", err)
	}
	if string(okRaw) != `{"ok":true}` {
		t.Errorf("OKResult = %s, want {\"ok\":true}", okRaw)
	}
}
