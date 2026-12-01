package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestDecodeSaveConverterResultChecksTarCopyError(t *testing.T) {
	okOut, err := json.Marshal(converterReply{Meta: &image.SaveMeta{Ref: "myimg", Size: 1024}})
	if err != nil {
		t.Fatal(err)
	}

	// Stream reset after a tar entry boundary must fail rather than return Meta.
	if _, err := decodeSaveConverterResult(context.Background(), okOut, "", nil, link.ErrRefused, "myimg", "host-a", false); !errors.Is(err, link.ErrRefused) {
		t.Fatalf("copyErr=ErrRefused got %v, want wrapped link.ErrRefused", err)
	}
	// Link loss during tar copy maps to errSaveLinkLost.
	if _, err := decodeSaveConverterResult(context.Background(), okOut, "", nil, link.ErrLinkClosed, "myimg", "host-a", false); !errors.Is(err, errSaveLinkLost) {
		t.Fatalf("copyErr=ErrLinkClosed got %v, want errSaveLinkLost", err)
	}
	// Non-link I/O error during tar copy must also fail.
	ioErr := errors.New("short stream read")
	if _, err := decodeSaveConverterResult(context.Background(), okOut, "", nil, ioErr, "myimg", "host-a", false); !errors.Is(err, ioErr) {
		t.Fatalf("copyErr=ioErr got %v, want wrapped ioErr", err)
	}

	// Intentional early converter rejection (image_secret) must still win over a
	// broken pipe on stdin copy.
	secretOut, err := json.Marshal(converterReply{
		Error: &proto.Error{Code: image.CodeSecret, Message: "secret found", Hint: "Remove the secret."},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeSaveConverterResult(context.Background(), secretOut, "", errors.New("exit status 1"), errors.New("broken pipe"), "myimg", "host-a", false)
	ie, ok := image.AsError(err)
	if !ok || ie.Code != image.CodeSecret {
		t.Fatalf("secret rejection got %v, want image.CodeSecret", err)
	}
}
