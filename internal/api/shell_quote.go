package api

import "strings"

// ShellQuote quotes s as one word for a POSIX shell. A non-empty word made
// only of ASCII letters, digits and . _ / - stays as it is; everything else
// (including empty strings, whitespace, control characters and shell
// metacharacters) is single-quoted with embedded single quotes escaped.
func ShellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// QuoteSSHProxyCommandArg quotes one executable or argument token for an
// OpenSSH ProxyCommand directive: every '%' is doubled so OpenSSH does not
// expand percent tokens, and ShellQuote single-quotes the result whenever it
// is empty or contains characters outside safe unquoted shell words.
func QuoteSSHProxyCommandArg(s string) string {
	return ShellQuote(strings.ReplaceAll(s, "%", "%%"))
}
