package process

import (
	"os"
	"testing"

	"github.com/iamlakshya/simstim/internal/image/imagetest"
)

func TestMain(m *testing.M) {
	code := m.Run()
	imagetest.Cleanup()
	os.Exit(code)
}
