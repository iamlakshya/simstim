//go:build linux

package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/proto"
)

type converterReply struct {
	Meta  *image.SaveMeta `json:"meta,omitempty"`
	Error *proto.Error    `json:"error,omitempty"`
}

func runJailedSaveConverter(ctx context.Context, exe string, tarStream io.ReadCloser, stageDir, saveID string, cfg image.SaveStageConfig) (image.SaveMeta, error) {
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return image.SaveMeta{}, fmt.Errorf("encode image save config: %w", err)
	}
	defer clear(cfgBytes)

	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return image.SaveMeta{}, fmt.Errorf("create image converter pipe: %w", err)
	}
	spec := jail.ConverterSpec(
		[]string{exe, "image-save-convert", stageDir, saveID},
		nil,
		[]string{stageDir},
	)
	spec.Files = []*os.File{cfgR}
	spec.ExecHelper = exe

	cmd, err := jail.Command(ctx, spec)
	if err != nil {
		_ = cfgR.Close()
		_ = cfgW.Close()
		return image.SaveMeta{}, fmt.Errorf("prepare jailed image converter: %w", err)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_ = cfgR.Close()
		_ = cfgW.Close()
		jail.CloseInternalFiles(cmd, len(spec.Files))
		return image.SaveMeta{}, fmt.Errorf("create image converter stdin pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = cfgR.Close()
		_ = cfgW.Close()
		jail.CloseInternalFiles(cmd, len(spec.Files))
		return image.SaveMeta{}, fmt.Errorf("start jailed image converter: %w", err)
	}
	_ = cfgR.Close()
	jail.CloseInternalFiles(cmd, len(spec.Files))

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		if tarStream != nil {
			_, _ = io.Copy(stdinPipe, tarStream)
		}
		_ = stdinPipe.Close()
	}()

	writeDone := make(chan error, 1)
	go func() {
		_, werr := cfgW.Write(cfgBytes)
		cerr := cfgW.Close()
		if werr != nil {
			writeDone <- werr
			return
		}
		writeDone <- cerr
	}()

	waitErr := cmd.Wait()
	if tarStream != nil {
		_ = tarStream.Close()
	}
	<-copyDone
	<-writeDone

	var rep converterReply
	if stdout.Len() > 0 && json.Unmarshal(stdout.Bytes(), &rep) == nil {
		if rep.Error != nil {
			return image.SaveMeta{}, &image.Error{
				Code:    rep.Error.Code,
				Message: rep.Error.Message,
				Hint:    rep.Error.Hint,
			}
		}
		if waitErr == nil && rep.Meta != nil {
			return *rep.Meta, nil
		}
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return image.SaveMeta{}, fmt.Errorf("jailed image converter failed: %s", msg)
		}
		return image.SaveMeta{}, fmt.Errorf("jailed image converter failed: %w", waitErr)
	}
	return image.SaveMeta{}, errors.New("jailed image converter returned an empty reply")
}
