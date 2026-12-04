package supervisor

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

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

	// Unconfirmed scope teardown must retain stageDir and surface stop_failed,
	// whereas a normal converter error removes stageDir.
	stageKeep := filepath.Join(t.TempDir(), "stage-keep")
	if err := os.MkdirAll(stageKeep, 0o700); err != nil {
		t.Fatal(err)
	}
	scopeErr := &proto.Error{Code: "stop_failed", Message: "scope still loaded", Hint: "Check systemctl."}
	wrapped := wrapSaveScopeTeardownError(scopeErr, errors.New("converter killed"))
	pe := handleFailedSaveConverter(stageKeep, wrapped, true, "my-vps/app")
	if pe == nil || pe.Code != "stop_failed" {
		t.Fatalf("handleFailedSaveConverter(scope teardown failed) = %+v, want stop_failed", pe)
	}
	if _, err := os.Stat(stageKeep); err != nil {
		t.Fatalf("stageDir removed despite unconfirmed scope teardown: %v", err)
	}

	stageDrop := filepath.Join(t.TempDir(), "stage-drop")
	if err := os.MkdirAll(stageDrop, 0o700); err != nil {
		t.Fatal(err)
	}
	peDrop := handleFailedSaveConverter(stageDrop, errors.New("converter failed"), false, "my-vps/app")
	if peDrop == nil || peDrop.Code != "image_save_failed" {
		t.Fatalf("handleFailedSaveConverter(normal failure) = %+v, want image_save_failed", peDrop)
	}
	if _, err := os.Stat(stageDrop); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stageDir survived normal converter failure: %v", err)
	}
}

func openTestLayerLinkPair(t *testing.T) (supSt, guestSt *link.Stream) {
	t.Helper()
	a, b := net.Pipe()
	supLink := link.New(a, link.Supervisor, link.Options{})
	guestLink := link.New(b, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})
	accepted := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			accepted <- st
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := supLink.Open(ctx, link.KindLayer, nil)
	if err != nil {
		t.Fatalf("open layer stream: %v", err)
	}
	return st, <-accepted
}

func writeOneEntryTar(t *testing.T, w io.Writer, closeTar bool) {
	t.Helper()
	tw := tar.NewWriter(w)
	body := []byte("hello\n")
	if err := tw.WriteHeader(&tar.Header{
		Name: "etc/marker",
		Mode: 0o644,
		Size: int64(len(body)),
	}); err != nil {
		t.Fatalf("tar WriteHeader: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("tar Write: %v", err)
	}
	if closeTar {
		if err := tw.Close(); err != nil {
			t.Fatalf("tar Close: %v", err)
		}
	}
}

func TestFinishSaveTarCopyOrdering(t *testing.T) {
	okOut, err := json.Marshal(converterReply{Meta: &image.SaveMeta{Ref: "myimg", Size: 1024}})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("delayed_eof_succeeds_after_clean_converter_exit", func(t *testing.T) {
		supSt, guestSt := openTestLayerLinkPair(t)
		pipeR, pipeW := io.Pipe()
		copyDone := make(chan error, 1)
		go func() {
			_, cerr := io.Copy(pipeW, supSt)
			_ = pipeW.Close()
			copyDone <- cerr
		}()

		// Guest writes a valid tar (including the two 512-byte zero blocks) and
		// delays FIN slightly so the converter finishes reading before FIN arrives.
		go func() {
			var buf bytes.Buffer
			writeOneEntryTar(t, &buf, true)
			_, _ = guestSt.Write(buf.Bytes())
			time.Sleep(40 * time.Millisecond)
			_ = guestSt.Close()
		}()

		// Simulate converter reading tar to io.EOF (returns right after the two
		// zero blocks, before guestSt.Close sends FIN) and exiting cleanly.
		tr := tar.NewReader(pipeR)
		for {
			if _, rerr := tr.Next(); errors.Is(rerr, io.EOF) {
				break
			} else if rerr != nil {
				t.Fatalf("tar.Next: %v", rerr)
			}
		}
		_ = pipeR.Close()

		copyErr := finishSaveTarCopy(context.Background(), supSt, copyDone, nil, time.Second)
		if copyErr != nil {
			t.Fatalf("finishSaveTarCopy returned %v for valid tar with delayed FIN, want nil", copyErr)
		}
		meta, derr := decodeSaveConverterResult(context.Background(), okOut, "", nil, copyErr, "myimg", "host-a", false)
		if derr != nil || meta.Ref != "myimg" {
			t.Fatalf("decodeSaveConverterResult = (%+v, %v), want meta myimg / nil", meta, derr)
		}
	})

	t.Run("stream_error_before_tar_eof_fails", func(t *testing.T) {
		supSt, guestSt := openTestLayerLinkPair(t)
		pipeR, pipeW := io.Pipe()
		copyDone := make(chan error, 1)
		go func() {
			_, cerr := io.Copy(pipeW, supSt)
			_ = pipeW.Close()
			copyDone <- cerr
		}()

		// Guest writes one tar entry, waits until the converter reads it, and then
		// resets the stream without a tar trailer.
		entry1Read := make(chan struct{})
		go func() {
			var buf bytes.Buffer
			writeOneEntryTar(t, &buf, false)
			_, _ = guestSt.Write(buf.Bytes())
			<-entry1Read
			_ = guestSt.CloseRefused()
		}()

		tr := tar.NewReader(pipeR)
		if _, rerr := tr.Next(); rerr != nil {
			t.Fatalf("first tar.Next: %v", rerr)
		}
		if _, rerr := io.ReadAll(tr); rerr != nil {
			t.Fatalf("read first tar entry body: %v", rerr)
		}
		close(entry1Read)
		if _, rerr := tr.Next(); !errors.Is(rerr, io.EOF) {
			t.Fatalf("second tar.Next = %v, want io.EOF at entry boundary", rerr)
		}
		_ = pipeR.Close()

		copyErr := finishSaveTarCopy(context.Background(), supSt, copyDone, nil, time.Second)
		if !errors.Is(copyErr, link.ErrRefused) {
			t.Fatalf("finishSaveTarCopy = %v, want link.ErrRefused", copyErr)
		}
		if _, derr := decodeSaveConverterResult(context.Background(), okOut, "", nil, copyErr, "myimg", "host-a", false); !errors.Is(derr, link.ErrRefused) {
			t.Fatalf("decodeSaveConverterResult = %v, want wrapped link.ErrRefused", derr)
		}
	})

	t.Run("stalled_stream_after_zero_blocks_bounded_by_grace", func(t *testing.T) {
		supSt, guestSt := openTestLayerLinkPair(t)
		defer guestSt.Close()
		pipeR, pipeW := io.Pipe()
		copyDone := make(chan error, 1)
		go func() {
			_, cerr := io.Copy(pipeW, supSt)
			_ = pipeW.Close()
			copyDone <- cerr
		}()

		go func() {
			var buf bytes.Buffer
			writeOneEntryTar(t, &buf, true)
			_, _ = guestSt.Write(buf.Bytes())
			// Deliberately never close guestSt to simulate a stalled peer.
		}()

		tr := tar.NewReader(pipeR)
		for {
			if _, rerr := tr.Next(); errors.Is(rerr, io.EOF) {
				break
			} else if rerr != nil {
				t.Fatalf("tar.Next: %v", rerr)
			}
		}
		_ = pipeR.Close()

		start := time.Now()
		copyErr := finishSaveTarCopy(context.Background(), supSt, copyDone, nil, 50*time.Millisecond)
		elapsed := time.Since(start)
		if copyErr == nil {
			t.Fatal("expected non-nil copyErr after stalled stream hit drain grace")
		}
		if elapsed > time.Second {
			t.Fatalf("finishSaveTarCopy took %v, exceeded grace bound", elapsed)
		}
	})

	t.Run("early_converter_failure_closes_stream_without_waiting_grace", func(t *testing.T) {
		supSt, guestSt := openTestLayerLinkPair(t)
		defer guestSt.Close()
		copyDone := make(chan error, 1)
		go func() {
			_, cerr := io.Copy(io.Discard, supSt)
			copyDone <- cerr
		}()

		start := time.Now()
		_ = finishSaveTarCopy(context.Background(), supSt, copyDone, errors.New("exit status 1"), 10*time.Second)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("early converter failure waited %v instead of closing stream immediately", elapsed)
		}
	})
}
