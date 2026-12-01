package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

type stubBridgeTransport struct {
	features []string
	handle   func(proto.Request) (any, *proto.Error)
}

func (s *stubBridgeTransport) Start(ctx context.Context, _ string) (Proc, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		_ = inW.Close()
		_ = outR.Close()
	})
	go func() {
		defer stop()
		defer close(done)
		defer func() { _ = outW.Close() }()
		br := bufio.NewReader(inR)
		pw := proto.NewWriter(outW)
		f, err := proto.Read(br)
		if err != nil || f.Type != proto.THello {
			return
		}
		_ = pw.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "bridge",
			Features: s.features,
		})
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			if f.Type == proto.TPing {
				_ = pw.Write(proto.TPong, f.Payload)
				continue
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				return
			}
			res, perr := s.handle(req)
			resp := proto.Response{ID: req.ID}
			if perr != nil {
				resp.Error = perr
			} else {
				resp.OK = true
				if res != nil {
					resp.Result, _ = json.Marshal(res)
				}
			}
			_ = pw.WriteJSON(proto.TResponse, resp)
		}
	}()
	return &pipeBridgeProc{stdin: inW, stdout: outR, done: done}, nil
}

func (s *stubBridgeTransport) Run(_ context.Context, _ string, _ io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}

func (s *stubBridgeTransport) ReachHint() string { return "check stub bridge" }

func dialStubBridgeConn(t *testing.T, hostName string, features []string, handle func(proto.Request) (any, *proto.Error)) *Conn {
	t.Helper()
	tr := &stubBridgeTransport{features: features, handle: handle}
	conn, err := dial(t.Context(), Host{Name: hostName, SSH: hostName, Trusted: true}, route{t: tr})
	if err != nil {
		t.Fatalf("dial stub bridge: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestSavedImageMissingStartError(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	digest := "sha256:" + strings.Repeat("d", 64)
	rootHash := strings.Repeat("e", 64)
	if _, err := image.PinSaved(ImagesLockPath(), "p55check", digest, "ha", image.LockPlatform{
		Arch:       "amd64",
		Digest:     digest,
		RootHash:   rootHash,
		DataBlocks: 128,
		RootFrom:   "ha",
	}, false); err != nil {
		t.Fatalf("PinSaved: %v", err)
	}

	assertGoneErr := func(t *testing.T, err error) {
		t.Helper()
		var ue *UserError
		if !errors.As(err, &ue) {
			t.Fatalf("expected *UserError, got %T: %v", err, err)
		}
		if ue.Code != "image_missing" || ue.Kind != KindFailed {
			t.Fatalf("got Code=%q Kind=%v, want image_missing / KindFailed (%+v)", ue.Code, ue.Kind, ue)
		}
		if !strings.Contains(ue.Msg, "saved image p55check was removed from ha") || !strings.Contains(ue.Msg, "cannot be pulled") {
			t.Errorf("unexpected error message: %q", ue.Msg)
		}
		if !strings.Contains(ue.Hint, "image save ha/<session> p55check --replace") || !strings.Contains(ue.Hint, ImagesLockPath()) {
			t.Errorf("unexpected Try hint: %q", ue.Hint)
		}
	}

	t.Run("PrepareSessionImage detects missing saved image via image.ls", func(t *testing.T) {
		conn := dialStubBridgeConn(t, "ha", []string{"images"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case api.OpImageLs:
				return []api.ImageRecord{}, nil
			case api.OpDoctor:
				return HostInfo{Arch: "amd64"}, nil
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
			}
		})
		_, err := conn.PrepareSessionImage(context.Background(), Settings{}, "p55check")
		assertGoneErr(t, err)
	})

	t.Run("PrepareSessionImage accepts saved image when present on host", func(t *testing.T) {
		conn := dialStubBridgeConn(t, "ha", []string{"images"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case api.OpImageLs:
				return []api.ImageRecord{{Ref: "p55check", Digest: digest, PlatformDigest: digest, RootHash: rootHash, Saved: true}}, nil
			case api.OpDoctor:
				return HostInfo{Arch: "amd64"}, nil
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
			}
		})
		pin, err := conn.PrepareSessionImage(context.Background(), Settings{}, "p55check")
		if err != nil {
			t.Fatalf("PrepareSessionImage(present): %v", err)
		}
		if pin.Ref != "p55check" || pin.Digest != digest {
			t.Fatalf("unexpected pin: %+v", pin)
		}
	})

	t.Run("NewSession enriches host not_found on saved image when image vanishes before OpNew", func(t *testing.T) {
		conn := dialStubBridgeConn(t, "ha", []string{"sandbox"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case "sandbox.probe":
				return api.CapProbe{}, nil
			case api.OpNew:
				return nil, &proto.Error{
					Code:    image.CodeNotFound,
					Message: `no stored image matches "` + digest + `"`,
					Hint:    "List stored images with `image ls`.",
				}
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
			}
		})
		_, err := conn.NewSession(context.Background(), NewArgs{
			Agent: "shell",
			Wall:  api.LevelMicroVM,
			Image: "p55check",
		})
		assertGoneErr(t, err)
	})

	t.Run("NewSession enriches host image_missing on saved image queried by bare digest", func(t *testing.T) {
		conn := dialStubBridgeConn(t, "ha", []string{"sandbox"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case "sandbox.probe":
				return api.CapProbe{}, nil
			case api.OpNew:
				return nil, &proto.Error{
					Code:    "image_missing",
					Message: `no stored image matches "` + digest + `"`,
					Hint:    "List stored images with `image ls`.",
				}
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
			}
		})
		_, err := conn.NewSession(context.Background(), NewArgs{
			Agent: "shell",
			Wall:  api.LevelProcess,
			Image: digest,
		})
		assertGoneErr(t, err)
	})

	t.Run("PrepareSessionImage refuses saved image on another host with image_elsewhere", func(t *testing.T) {
		conn := dialStubBridgeConn(t, "other", []string{"images"}, func(req proto.Request) (any, *proto.Error) {
			switch req.Op {
			case api.OpDoctor:
				return HostInfo{Arch: "amd64"}, nil
			default:
				return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
			}
		})
		_, err := conn.PrepareSessionImage(context.Background(), Settings{}, "p55check")
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != image.CodeElsewhere || ue.Kind != KindRefused {
			t.Fatalf("PrepareSessionImage(other) = %T %v, want image_elsewhere (KindRefused)", err, err)
		}
	})
}
