package host

import (
	"bufio"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestHost2HolderRequestHintsAndJSONValidation(t *testing.T) {
	h := newTestHolder(t, "reqh2345")
	h.exited = true

	// 1. Incompatible protocol hello returns a proto.Error with a Hint.
	sProto, cProto := net.Pipe()
	doneProto := make(chan struct{})
	go func() {
		defer close(doneProto)
		h.serve(sProto, false)
	}()
	pw := proto.NewWriter(cProto)
	pr := bufio.NewReader(cProto)
	_ = pw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: "999", Version: "0.0", Role: "client"})
	f, err := proto.Read(pr)
	if err != nil || f.Type != proto.TError {
		t.Fatalf("incompatible hello frame = %v err=%v, want TError", f.Type, err)
	}
	var perr proto.Error
	if err := json.Unmarshal(f.Payload, &perr); err != nil {
		t.Fatal(err)
	}
	if perr.Code != "protocol" || strings.TrimSpace(perr.Hint) == "" {
		t.Fatalf("protocol error = %+v, want code=protocol and non-empty hint", perr)
	}
	_ = cProto.Close()
	<-doneProto

	// 2. Session-socket requests with bad JSON, bad name, unknown op, and exited send.
	sSess, cSess := net.Pipe()
	doneSess := make(chan struct{})
	go func() {
		defer close(doneSess)
		h.serve(sSess, false)
	}()
	r, w := dialProtoHello(t, cSess, "client")
	cases := []struct {
		name string
		req  proto.Request
		code string
	}{
		{"bad_peek_json", proto.Request{ID: 1, Op: api.OpPeek, Args: json.RawMessage(`{"bytes":"nope"}`)}, "bad_request"},
		{"bad_name", proto.Request{ID: 2, Op: api.OpRename, Args: json.RawMessage(`{"name":"abcd2345"}`)}, "bad_name"},
		{"unknown_op", proto.Request{ID: 3, Op: "no_such_op"}, "unknown_op"},
		{"bad_send_json", proto.Request{ID: 4, Op: api.OpSend, Args: json.RawMessage(`"not-an-object"`)}, "bad_request"},
		{"exited_send", proto.Request{ID: 5, Op: api.OpSend, Args: json.RawMessage(`{"text":"hi"}`)}, "exited"},
	}
	for _, tc := range cases {
		if err := w.WriteJSON(proto.TRequest, tc.req); err != nil {
			t.Fatalf("%s write: %v", tc.name, err)
		}
		rf, err := proto.Read(r)
		if err != nil || rf.Type != proto.TResponse {
			t.Fatalf("%s read: type=%v err=%v", tc.name, rf.Type, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(rf.Payload, &resp); err != nil {
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		if resp.OK || resp.Error == nil {
			t.Fatalf("%s expected error, got %+v", tc.name, resp)
		}
		if resp.Error.Code != tc.code {
			t.Errorf("%s code = %q, want %q", tc.name, resp.Error.Code, tc.code)
		}
		if strings.TrimSpace(resp.Error.Hint) == "" {
			t.Errorf("%s returned empty Hint: %+v", tc.name, resp.Error)
		}
	}
	_ = cSess.Close()
	<-doneSess

	// 3. Hook socket rejects invalid hook JSON with bad_request + Hint.
	sHook, cHook := net.Pipe()
	doneHook := make(chan struct{})
	go func() {
		defer close(doneHook)
		h.serve(sHook, true)
	}()
	hr, hw := dialProtoHello(t, cHook, roleHook)
	if err := hw.WriteJSON(proto.TRequest, proto.Request{ID: 9, Op: "hook", Args: json.RawMessage(`"not-an-object"`)}); err != nil {
		t.Fatal(err)
	}
	hf, err := proto.Read(hr)
	if err != nil || hf.Type != proto.TResponse {
		t.Fatalf("hook bad json frame=%v err=%v", hf.Type, err)
	}
	var hresp proto.Response
	if err := json.Unmarshal(hf.Payload, &hresp); err != nil {
		t.Fatal(err)
	}
	if hresp.OK || hresp.Error == nil || hresp.Error.Code != "bad_request" || strings.TrimSpace(hresp.Error.Hint) == "" {
		t.Fatalf("hook bad json response = %+v, want bad_request with Hint", hresp)
	}
	_ = cHook.Close()
	<-doneHook
}
