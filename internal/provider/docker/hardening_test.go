package docker_test

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/docker"
)

func TestCreateRejectsUnsafeImageNames(t *testing.T) {
	dir := setup(t)
	for _, bad := range []string{
		"--privileged",
		"-v=/:/host",
		"debian stable",
		"debian\tlatest",
		"debian\nlatest",
		"debian\x00latest",
	} {
		_, err := (docker.Provider{}).Create(context.Background(), provider.Request{Name: "box", Image: bad})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "bad_image" || ue.Kind != client.KindUsage || ue.Hint == "" {
			t.Errorf("Create(image=%q) = %#v, want bad_image KindUsage UserError with Hint", bad, err)
		}
	}
	if log := calls(dir); log != "" {
		t.Fatalf("docker was invoked despite invalid image names:\n%s", log)
	}
}

func TestTransportRunBoundsOutputAndWaitDelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake docker")
	}
	setup(t)
	if _, err := (docker.Provider{}).Create(context.Background(), provider.Request{Name: "cap"}); err != nil {
		t.Fatal(err)
	}
	tr := &docker.Transport{Container: provider.MachineName("cap"), User: "user"}

	origMax := provider.MaxOutputBytes
	provider.MaxOutputBytes = 64
	t.Cleanup(func() { provider.MaxOutputBytes = origMax })

	out, err := tr.Run(context.Background(), "printf '%0128d' 0", nil)
	if !errors.Is(err, provider.ErrOutputLimit) {
		t.Fatalf("Run overflow err = %v, want ErrOutputLimit", err)
	}
	if len(out) > 64 {
		t.Fatalf("Run overflow captured %d bytes, want <= 64", len(out))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = tr.Run(ctx, "(sleep 10) & sleep 10", nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from docker Transport.Run")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("docker Transport.Run blocked %v on grandchild holding pipes open", elapsed)
	}
}
