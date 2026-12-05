package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply/digest"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/supply/semver"
)

func assertCanonicalObjectKeys(t *testing.T, data []byte) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("accepted non-object JSON %q: %v", string(data), err)
	}
	for k := range m {
		if k == "" {
			t.Fatalf("accepted empty JSON key in %q", string(data))
		}
		for i := range len(k) {
			c := k[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
			if !valid {
				t.Fatalf("accepted non-canonical JSON key %q in %q", k, string(data))
			}
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	validSHA := strings.Repeat("a", 64)
	f.Add([]byte(`{"op":"slots"}`))
	f.Add([]byte(`{"op":"update","meta_size":100,"sig_size":200,"size":1024}`))
	f.Add([]byte(`{"op":"store","sha256":"` + validSHA + `","size":4096}`))
	f.Add([]byte(`{"op":"prepare","session":"abcd2345"}`))
	f.Add([]byte(`{"op":"kill","session":"abcd2345"}`))
	f.Add([]byte(`{"op":"destroy","session":"abcd2345"}`))
	f.Add([]byte(`{"op":"copy","from":"abcd2345","to":"efgh2345"}`))
	f.Add([]byte(`{"op":"copy","from":"abcd2345/checkpoints/20261129T120000.000Z","to":"efgh2345"}`))
	f.Add([]byte(`{"op":"prune","keep":["` + validSHA + `"]}`))
	f.Add([]byte(`{"op":"start","session":"abcd2345","driver":"chv","vmm":"` + validSHA + `","kernel":"` + validSHA + `","tools":"` + validSHA + `","image":"` + validSHA + `","agents":"` + validSHA + `","tools_root_hash":"` + validSHA + `","tools_data_blocks":10,"image_root_hash":"` + validSHA + `","image_data_blocks":20,"cpus":2,"memory_mib":1024,"disk_max_gib":10}`))
	f.Add([]byte(`{"op":"unknown"}`))
	f.Add([]byte(`{"op":"slots","extra":true}`))
	f.Add([]byte(`{"op":"kill","session":"../root"}`))
	f.Add([]byte(`{"op":"kill","session":"../etc/passwd","Session":"abcd2345"}`))
	f.Add([]byte(`{"Op":"slots"}`))
	f.Add([]byte("{\"op\":\"kill\",\"\u017fession\":\"abcd2345\"}"))
	f.Add([]byte("{\"op\":\"prune\",\"\u212aeep\":[\"" + validSHA + "\"]}"))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := parseRequest(data)
		if err != nil {
			return
		}
		assertCanonicalObjectKeys(t, data)
		// Any accepted request MUST respect the 64 KiB cap and closed spec 21.9 invariants.
		if len(data) > maxRequestBytes {
			t.Fatalf("accepted request over 64 KiB (%d bytes)", len(data))
		}
		switch req.Op {
		case opUpdate:
			if req.Update.MetaSize <= 0 || req.Update.MetaSize > maxMetaBytes ||
				req.Update.SigSize <= 0 || req.Update.SigSize > maxSigBytes ||
				req.Update.Size <= 0 || req.Update.Size > maxBinaryBytes {
				t.Fatalf("accepted invalid update bounds: %+v", req.Update)
			}
		case opStore:
			if !digest.IsLowerSHA256Hex(req.Store.SHA256) || req.Store.Size <= 0 || req.Store.Size > maxStoreBytes {
				t.Fatalf("accepted invalid store request: %+v", req.Store)
			}
		case opPrepare:
			if !api.ValidSessionID(req.Prepare.Session) {
				t.Fatalf("accepted invalid prepare session %q", req.Prepare.Session)
			}
		case opStart:
			if !api.ValidSessionID(req.Start.Session) {
				t.Fatalf("accepted invalid start session %q", req.Start.Session)
			}
			for _, h := range []string{req.Start.VMM, req.Start.Kernel, req.Start.Tools, req.Start.Image, req.Start.Agents, req.Start.ToolsRootHash, req.Start.ImageRootHash} {
				if !digest.IsLowerSHA256Hex(h) {
					t.Fatalf("accepted invalid start digest %q", h)
				}
			}
		case opKill:
			if !api.ValidSessionID(req.Kill.Session) {
				t.Fatalf("accepted invalid kill session %q", req.Kill.Session)
			}
		case opDestroy:
			if !api.ValidSessionID(req.Destroy.Session) {
				t.Fatalf("accepted invalid destroy session %q", req.Destroy.Session)
			}
		case opCopy:
			if !validCopyRef(req.Copy.From) || !validCopyRef(req.Copy.To) || req.Copy.From == req.Copy.To {
				t.Fatalf("accepted invalid copy request: %+v", req.Copy)
			}
		case opPrune:
			if len(req.Prune.Keep) > maxKeepDigests {
				t.Fatalf("accepted oversized keep list: %d", len(req.Prune.Keep))
			}
			for _, d := range req.Prune.Keep {
				if !digest.IsLowerSHA256Hex(d) {
					t.Fatalf("accepted invalid prune digest %q", d)
				}
			}
		case opSlots:
		default:
			t.Fatalf("accepted unknown op %q", req.Op)
		}
	})
}

func FuzzDecodeLaunchEnvelope(f *testing.F) {
	validSHA := strings.Repeat("b", 64)
	f.Add([]byte(`{"role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`))
	f.Add([]byte(`{"role":"helper","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`))
	f.Add([]byte(`{"role":"helper","Role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`))
	f.Add([]byte("{\"role\":\"launch\",\"version\":\"0.6.0\",\"arch\":\"amd64\",\"\u017fha256\":\"" + validSHA + "\"}"))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := launch.DecodeEnvelope(data)
		if err != nil {
			return
		}
		assertCanonicalObjectKeys(t, data)
		if env.Role != launch.Role || (env.Arch != "amd64" && env.Arch != "arm64") || !digest.IsLowerSHA256Hex(env.SHA256) {
			t.Fatalf("accepted invalid launch envelope: %+v", env)
		}
		if _, err := semver.Parse(env.Version); err != nil {
			t.Fatalf("accepted invalid semver %q: %v", env.Version, err)
		}
	})
}
