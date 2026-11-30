package host

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	bridgeImageSaveTimeout = 15 * time.Minute
	bridgeImageKeepTimeout = 2 * time.Minute
	bridgeImageDropTimeout = 30 * time.Second
)

func (b *bridge) handleImageSave(req proto.Request) {
	var a api.ImageSaveArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		b.reply(req.ID, nil, UserError("bad_request", "the image.save request is not valid JSON", "Update the client."))
		return
	}
	defer clear(a.Secrets)

	m, err := checkImageSaveSession(a.ID)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	res, err := HolderRequest(m.ID, api.OpImageSave, a, bridgeImageSaveTimeout)
	b.reply(req.ID, res, imageProtoError(err))
}

func (b *bridge) handleImageKeep(req proto.Request) {
	var a api.ImageKeepArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		b.reply(req.ID, nil, UserError("bad_request", "the image.keep request is not valid JSON", "Update the client."))
		return
	}
	m, err := checkImageSaveSession(a.ID)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	res, err := HolderRequest(m.ID, api.OpImageKeep, a, bridgeImageKeepTimeout)
	b.reply(req.ID, res, imageProtoError(err))
}

func (b *bridge) handleImageDrop(req proto.Request) {
	var a api.ImageDropArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		b.reply(req.ID, nil, UserError("bad_request", "the image.drop request is not valid JSON", "Update the client."))
		return
	}
	if !validID(a.ID) {
		b.reply(req.ID, nil, UserError("not_found", "no session "+a.ID, "List sessions with `"+brand.Name+" ls`."))
		return
	}
	if alive(a.ID) {
		res, err := HolderRequest(a.ID, api.OpImageDrop, a, bridgeImageDropTimeout)
		b.reply(req.ID, res, imageProtoError(err))
		return
	}
	// If the session stopped between image.save and image.drop, still delete
	// the staged save so nothing stays behind.
	if err := ImageStore().DropSaved(a.SaveID); err != nil {
		b.reply(req.ID, nil, imageProtoError(err))
		return
	}
	b.reply(req.ID, api.OKResult{OK: true}, nil)
}

func checkImageSaveSession(id string) (*Manifest, error) {
	if !validID(id) {
		return nil, UserError("not_found", "no session "+id, "List sessions with `"+brand.Name+" ls`.")
	}
	m, err := LoadManifest(id)
	if err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions with `"+brand.Name+" ls`.")
	}
	label := strings.TrimSpace(m.Name)
	if label == "" {
		label = m.ID
	}
	hostLabel := strings.TrimSpace(m.HostName)
	if hostLabel == "" {
		hostLabel = "<host>"
	}
	if m.Wall == nil || m.Wall.Level != api.LevelMicroVM {
		level := api.LevelNone
		if m.Wall != nil && m.Wall.Level != "" {
			level = m.Wall.Level
		}
		return nil, UserError(
			image.CodeWall,
			fmt.Sprintf("image save needs a microvm sandbox, and %s runs at %s", label, level),
			fmt.Sprintf("%s new %s --wall microvm, set it up there, then save", brand.Name, hostLabel),
		)
	}
	if !alive(m.ID) {
		return nil, UserError(
			"sandbox_stopped",
			label+" is stopped; start it before saving an image",
			fmt.Sprintf("%s resume %s/%s", brand.Name, hostLabel, label),
		)
	}
	return m, nil
}
