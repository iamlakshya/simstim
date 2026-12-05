package client

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestStreamsContextRoundTripAndDefaults(t *testing.T) {
	t.Parallel()
	def := StreamsFrom(context.Background())
	if def.In != nil || def.Out != io.Discard || def.Err != io.Discard {
		t.Fatalf("default StreamsFrom = %+v, want nil In and io.Discard Out/Err", def)
	}
	var outBuf, errBuf bytes.Buffer
	in := strings.NewReader("hello\n")
	ctx := WithStreams(context.Background(), Streams{In: in, Out: &outBuf, Err: &errBuf})
	got := StreamsFrom(ctx)
	if got.In != in || got.Out != &outBuf || got.Err != &errBuf {
		t.Fatalf("StreamsFrom did not preserve injected streams")
	}
	// Partial Streams fills missing Out/Err with io.Discard.
	partial := StreamsFrom(WithStreams(context.Background(), Streams{In: in}))
	if partial.In != in || partial.Out != io.Discard || partial.Err != io.Discard {
		t.Fatalf("partial StreamsFrom = %+v, want io.Discard defaults", partial)
	}
}

func TestSecretFromCommandUsesContextStreams(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	var errBuf bytes.Buffer
	ctx := WithStreams(context.Background(), Streams{
		In:  strings.NewReader("stdin-token\n"),
		Err: &errBuf,
	})
	tok, err := SecretFromCommand(ctx, "printf 'prompt stderr\\n' >&2; IFS= read -r v; printf '%s\\n' \"$v\"")
	if err != nil {
		t.Fatalf("SecretFromCommand: %v", err)
	}
	if tok != "stdin-token" {
		t.Fatalf("tok = %q, want stdin-token", tok)
	}
	if errBuf.String() != "prompt stderr\n" {
		t.Fatalf("stderr = %q, want prompt stderr\\n", errBuf.String())
	}

	// With input off, injected stdin/stderr must not be wired to the command.
	errBuf.Reset()
	noInCtx := WithoutInput(WithStreams(context.Background(), Streams{
		In:  strings.NewReader("should-not-read\n"),
		Err: &errBuf,
	}))
	tok, err = SecretFromCommand(noInCtx, "printf 'hidden\\n' >&2; printf 'ok\\n'")
	if err != nil || tok != "ok" {
		t.Fatalf("WithoutInput SecretFromCommand = (%q, %v), want (ok, nil)", tok, err)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("WithoutInput leaked stderr %q", errBuf.String())
	}
}

func TestFetchSecretsTerminalUsesContextStreams(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	var errBuf bytes.Buffer
	ctx := WithStreams(context.Background(), Streams{
		In:  strings.NewReader("from-pipe\n"),
		Err: &errBuf,
	})
	s := DefaultSettings()
	s.Secrets = map[string]any{
		"MY_SECRET": "printf 'ask stderr\\n' >&2; IFS= read -r v; printf '%s\\n' \"$v\"",
	}
	got, err := FetchSecrets(ctx, s, []string{"MY_SECRET"}, true)
	if err != nil {
		t.Fatalf("FetchSecrets: %v", err)
	}
	if string(got["MY_SECRET"]) != "from-pipe" {
		t.Fatalf("secret = %q, want from-pipe", got["MY_SECRET"])
	}
	if errBuf.String() != "ask stderr\n" {
		t.Fatalf("stderr = %q, want ask stderr\\n", errBuf.String())
	}
}
