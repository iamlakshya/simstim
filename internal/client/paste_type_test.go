package client

import "testing"

func TestAllowedPasteContent(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"png", []byte("\x89PNG\r\n\x1a\nrest"), true},
		{"jpeg", []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}, true},
		{"gif87a", []byte("GIF87a..."), true},
		{"gif89a", []byte("GIF89a..."), true},
		{"webp", []byte("RIFF\x24\x00\x00\x00WEBPVP8 "), true},
		{"pdf", []byte("%PDF-1.7\n%"), true},
		{"zip", []byte("PK\x03\x04archive"), false},
		{"plain text", []byte("hello world\n"), false},
		{"shell script", []byte("#!/bin/sh\nid\n"), false},
		{"riff non-webp", []byte("RIFF\x24\x00\x00\x00WAVEfmt "), false},
		{"empty", nil, false},
	} {
		if got := AllowedPasteContent(tc.data); got != tc.want {
			t.Errorf("%s: AllowedPasteContent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPasteTypeAllowed(t *testing.T) {
	zip := []byte("PK\x03\x04archive")
	pdf := []byte("%PDF-1.7\n")
	if !pasteTypeAllowed(false, "images-and-pdf", zip) {
		t.Error("unwalled session should keep existing paste behaviour")
	}
	if pasteTypeAllowed(true, "images-and-pdf", zip) {
		t.Error("walled session with default setting must refuse .zip")
	}
	if pasteTypeAllowed(true, "", zip) {
		t.Error("walled session with empty setting must refuse .zip")
	}
	if !pasteTypeAllowed(true, "images-and-pdf", pdf) {
		t.Error("walled session with default setting must allow PDF")
	}
	if !pasteTypeAllowed(true, "any", zip) {
		t.Error(`walled session with paste = "any" must allow .zip`)
	}
}
