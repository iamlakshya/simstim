package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestShowAndJSONIncludeLeftOnLaptop(t *testing.T) {
	s := client.Session{
		ID:           "abcd2345",
		Name:         "app",
		Agent:        "claude",
		Cwd:          "/Users/me/src/app",
		State:        api.StateWorking,
		Alive:        true,
		LeftOnLaptop: []string{".env.local", "certs/dev.pem"},
	}
	desc := describeSession("box", s)
	if !strings.Contains(desc, "Left on this laptop") || !strings.Contains(desc, ".env.local, certs/dev.pem") {
		t.Fatalf("describeSession missing Left on this laptop line:\n%s", desc)
	}
	obj := sessionObject("box", s)
	if !slices.Equal(obj.LeftOnLaptop, s.LeftOnLaptop) {
		t.Fatalf("sessionObject.LeftOnLaptop = %v, want %v", obj.LeftOnLaptop, s.LeftOnLaptop)
	}
	item := mapSessionItem("box", s)
	if !slices.Equal(item.LeftOnLaptop, s.LeftOnLaptop) {
		t.Fatalf("mapSessionItem.LeftOnLaptop = %v, want %v", item.LeftOnLaptop, s.LeftOnLaptop)
	}
	entry := mapSessionEntry(s)
	if !slices.Equal(entry.LeftOnLaptop, s.LeftOnLaptop) {
		t.Fatalf("mapSessionEntry.LeftOnLaptop = %v, want %v", entry.LeftOnLaptop, s.LeftOnLaptop)
	}

	// Sessions with no skipped private files must not print the row.
	s.LeftOnLaptop = nil
	if strings.Contains(describeSession("box", s), "Left on this laptop") {
		t.Fatalf("describeSession printed Left on this laptop when empty")
	}
}

func TestMutagenIgnoreLeftBehind(t *testing.T) {
	rootSess := client.Session{
		Cwd:          "/Users/me/src/app",
		Wall:         &api.WallInfo{WorkspaceGuest: "/Users/me/src/app"},
		LeftOnLaptop: []string{".env.local", "certs/[dev].pem"},
	}
	got := mutagenIgnoreLeftBehind(rootSess)
	want := []string{"/.env.local", `/certs/\[dev\].pem`}
	if !slices.Equal(got, want) {
		t.Fatalf("mutagenIgnoreLeftBehind(root) = %v, want %v", got, want)
	}

	subSess := client.Session{
		Cwd:          "/Users/me/src/app/sub",
		Wall:         &api.WallInfo{WorkspaceGuest: "/Users/me/src/app"},
		LeftOnLaptop: []string{".env.local", "sub/certs/dev.pem"},
	}
	gotSub := mutagenIgnoreLeftBehind(subSess)
	wantSub := []string{"/certs/dev.pem"}
	if !slices.Equal(gotSub, wantSub) {
		t.Fatalf("mutagenIgnoreLeftBehind(sub) = %v, want %v", gotSub, wantSub)
	}
}

func TestConfigCheckMirrorPrivate(t *testing.T) {
	hosttest.New(t)

	writeConfigFiles(t, "[sandbox]\nmirror_private = \"refuse\"\n", "[[host]]\nname = \"box\"\nssh = \"box\"\n[host.sandbox]\nmirror_private = \"skip\"\n")
	out, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 0 {
		t.Fatalf("valid mirror_private config failed: code=%d\n%s", code, out)
	}

	writeConfigFiles(t, "[sandbox]\nmirror_private = \"refuze\"\n", "[[host]]\nname = \"box\"\nssh = \"box\"\n[host.sandbox]\nmirror_private = \"skp\"\n")
	out, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid mirror_private config code = %d, want 1\n%s", code, out)
	}
	var rep configReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	var sawGlobal, sawHost bool
	for _, f := range rep.Findings {
		if f.Code == "bad_value" && strings.Contains(f.Message, "sandbox.mirror_private") {
			if strings.Contains(f.Message, `host "box"`) {
				sawHost = true
			} else {
				sawGlobal = true
			}
			if len(f.Suggestions) == 0 {
				t.Errorf("finding %+v missing suggestions", f)
			}
		}
	}
	if !sawGlobal || !sawHost {
		t.Fatalf("findings = %+v, want both global and host sandbox.mirror_private errors", rep.Findings)
	}
}
