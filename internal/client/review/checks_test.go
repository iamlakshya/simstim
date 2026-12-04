package review

import "testing"

func TestCheckHiddenText(t *testing.T) {
	if CheckHiddenText([]byte("plain ASCII\twith\nnewlines\r\nand café 日本語")) {
		t.Error("plain text flagged as hidden")
	}
	if CheckHiddenText([]byte{0x00, 0x01, 0x02, 0xff}) {
		t.Error("binary control bytes flagged as hidden text")
	}
	for name, sample := range map[string]string{
		"bidi_rlo":          "ok\u202eevil",
		"zwsp":              "ok\u200bevil",
		"bom":               "\ufeffhello",
		"tag_char":          "hi" + string(rune(0xE0041)),
		"bidi_lri":          "x\u2066y",
		"word_joiner":       "a\u2060b",
		"variation_sel_16":  "a\ufe0fb",
		"variation_sel_sup": "a" + string(rune(0xE0100)) + "b",
	} {
		if !CheckHiddenText([]byte(sample)) {
			t.Errorf("%s (%q) was not flagged", name, sample)
		}
	}
}

func TestCheckGitmodulesCR(t *testing.T) {
	if CheckGitmodulesCR([]byte("[submodule \"a\"]\n\tpath = a\n\turl = https://example.com/a\n")) {
		t.Error("clean .gitmodules flagged")
	}
	if !CheckGitmodulesCR([]byte("[submodule \"a\"]\r\n\tpath = a\r\n")) {
		t.Error("CR in .gitmodules was not flagged")
	}
}

func TestCheckPackageJSONScripts(t *testing.T) {
	base := []byte(`{"name":"a","scripts":{"test":"go test"}}`)
	sameScripts := []byte(`{"name":"a","version":"1.0.0","scripts":{"test":"go test"}}`)
	diffScripts := []byte(`{"name":"a","scripts":{"test":"go test","postinstall":"evil"}}`)
	noScripts := []byte(`{"name":"a"}`)
	if CheckPackageJSONScripts(base, sameScripts) {
		t.Error("unchanged scripts flagged")
	}
	if CheckPackageJSONScripts(noScripts, noScripts) {
		t.Error("missing scripts flagged")
	}
	if !CheckPackageJSONScripts(base, diffScripts) {
		t.Error("added postinstall script was not flagged")
	}
	if !CheckPackageJSONScripts(nil, base) {
		t.Error("new package.json with scripts was not flagged")
	}
}
