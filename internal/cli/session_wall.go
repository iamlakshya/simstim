package cli

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func parseWallFlag(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	w := strings.ToLower(strings.TrimSpace(raw))
	switch w {
	case client.WallAuto, api.LevelNone, api.LevelProcess, api.LevelGVisor, api.LevelMicroVM, "plain":
		return w, nil
	default:
		return "", &client.UserError{
			Msg:  fmt.Sprintf("--wall: unknown wall level %q", raw),
			Hint: "Pass auto, process, gvisor, microvm or none.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
}
