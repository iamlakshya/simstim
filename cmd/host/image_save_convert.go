package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/proto"
)

type imageSaveConvertReply struct {
	Meta  *image.SaveMeta `json:"meta,omitempty"`
	Error *proto.Error    `json:"error,omitempty"`
}

// runImageSaveConvert runs inside the converter jail (spec 5.6, 21.3):
// it reads SaveStageConfig JSON from inherited fd 3 (keeping secrets strictly
// in memory, never on disk or argv/env), converts the guest tar stream from
// stdin into stageDir, and writes the structured JSON reply to stdout.
func runImageSaveConvert(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: image-save-convert <stage-dir> <save-id>")
	}
	stageDir, saveID := args[0], args[1]

	cfgFile := os.NewFile(3, "save-config")
	if cfgFile == nil {
		return errors.New("missing save config on fd 3")
	}
	raw, err := io.ReadAll(io.LimitReader(cfgFile, 32<<20))
	_ = cfgFile.Close()
	defer clear(raw)
	if err != nil {
		return fmt.Errorf("read save config from fd 3: %w", err)
	}
	var cfg image.SaveStageConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("decode save config: %w", err)
	}
	defer cfg.ClearSensitive()
	if cfg.MemoryLimit > 0 {
		debug.SetMemoryLimit(cfg.MemoryLimit)
	}

	meta, err := image.StageSaveFromTar(os.Stdin, stageDir, saveID, cfg)
	if err != nil {
		pe := &proto.Error{Code: "image_save_failed", Message: err.Error(), Hint: "Try again."}
		if ie, ok := image.AsError(err); ok {
			pe = &proto.Error{Code: ie.Code, Message: ie.Message, Hint: ie.Hint}
		}
		if eerr := json.NewEncoder(os.Stdout).Encode(imageSaveConvertReply{Error: pe}); eerr != nil {
			return fmt.Errorf("encode save error reply: %w", eerr)
		}
		return nil
	}
	if eerr := json.NewEncoder(os.Stdout).Encode(imageSaveConvertReply{Meta: &meta}); eerr != nil {
		return fmt.Errorf("encode save meta reply: %w", eerr)
	}
	return nil
}
