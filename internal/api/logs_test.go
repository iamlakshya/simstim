package api

import (
	"testing"
	"time"
)

func TestParseSessionLogLine(t *testing.T) {
	t.Run("slog text line", func(t *testing.T) {
		raw := `time=2026-10-15T09:12:03.512+00:00 level=WARN msg="snapshot failed, replaying the ring" err="the shadow terminal did not answer within 3s. Try: attach again" pid=42`
		e, ts, ok := ParseSessionLogLine(LogSourceHolder, raw)
		if !ok {
			t.Fatal("expected ok=true")
		}
		if e.Source != LogSourceHolder || e.Level != "warn" || e.Message != "snapshot failed, replaying the ring" {
			t.Fatalf("entry = %+v", e)
		}
		if ts.UTC().Format(time.RFC3339) != "2026-10-15T09:12:03Z" {
			t.Errorf("ts = %v", ts)
		}
		if e.Fields["err"] != "the shadow terminal did not answer within 3s. Try: attach again" || e.Fields["pid"] != "42" {
			t.Errorf("fields = %+v", e.Fields)
		}
	})

	t.Run("json log line", func(t *testing.T) {
		raw := `{"time":"2026-11-29T10:00:01Z","level":"INFO","msg":"setup step done","exit":0}`
		e, ts, ok := ParseSessionLogLine(LogSourceSetup, raw)
		if !ok {
			t.Fatal("expected ok=true")
		}
		if e.Source != LogSourceSetup || e.Level != "info" || e.Message != "setup step done" || e.Fields["exit"] != "0" {
			t.Fatalf("entry = %+v", e)
		}
		if ts.UTC().Format(time.RFC3339) != "2026-11-29T10:00:01Z" {
			t.Errorf("ts = %v", ts)
		}
	})

	t.Run("timestamped plain setup line", func(t *testing.T) {
		raw := `2026-11-29T10:00:02Z installing npm packages`
		e, ts, ok := ParseSessionLogLine(LogSourceSetup, raw)
		if !ok {
			t.Fatal("expected ok=true")
		}
		if e.Time != "2026-11-29T10:00:02Z" || e.Message != "installing npm packages" || ts.IsZero() {
			t.Fatalf("entry=%+v ts=%v", e, ts)
		}
	})

	t.Run("plain untimestamped line", func(t *testing.T) {
		e, ts, ok := ParseSessionLogLine(LogSourceSetup, "npm ERR! missing script: build\n")
		if !ok {
			t.Fatal("expected ok=true")
		}
		if e.Time != "" || !ts.IsZero() || e.Message != "npm ERR! missing script: build" {
			t.Fatalf("entry=%+v ts=%v", e, ts)
		}
	})

	t.Run("blank line ignored", func(t *testing.T) {
		if _, _, ok := ParseSessionLogLine(LogSourceHolder, "   \r\n"); ok {
			t.Fatal("expected blank line to return ok=false")
		}
	})
}
