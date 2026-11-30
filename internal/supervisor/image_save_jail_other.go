//go:build !linux

package supervisor

import (
	"context"
	"io"

	"github.com/iamlakshya/simstim/internal/image"
)

func runJailedSaveConverter(_ context.Context, _ string, tarStream io.ReadCloser, stageDir, saveID string, cfg image.SaveStageConfig, _ int64, _ string, _ func() bool) (image.SaveMeta, error) {
	return image.StageSaveFromTar(tarStream, stageDir, saveID, cfg)
}
