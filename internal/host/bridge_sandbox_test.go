package host

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestBridgeHostFactsOp(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	_ = wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "gvisor", Level: wall.GVisor, OK: true},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var got proto.Response
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	br := &bridge{w: proto.NewWriter(pw)}

	done := make(chan error, 1)
	go func() {
		f, rerr := proto.Read(bufio.NewReader(pr))
		if rerr != nil {
			done <- rerr
			return
		}
		done <- json.Unmarshal(f.Payload, &got)
	}()

	if !br.handleSandbox(ctx, proto.Request{ID: 7, Op: api.OpHostFacts}) {
		t.Fatal("handleSandbox did not handle host.facts")
	}
	_ = pw.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for host.facts reply")
	}
	if !got.OK {
		t.Fatalf("host.facts failed: %+v", got.Error)
	}
	var facts api.HostFacts
	if err := json.Unmarshal(got.Result, &facts); err != nil {
		t.Fatalf("unmarshal HostFacts: %v", err)
	}
	if facts.Level != api.LevelGVisor || facts.Arch != runtime.GOARCH {
		t.Errorf("facts = %+v, want level=gvisor arch=%s", facts, runtime.GOARCH)
	}
}
