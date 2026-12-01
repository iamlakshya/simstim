package client

import "strings"

// ShellWord is w as a word that a shell reads back as w, without the
// control and hidden characters that a terminal would act on. It is quoted
// with single quotes when a shell would split it or read it as something
// else. A hint that repeats a word of the user's, such as an SSH target,
// uses it.
func ShellWord(w string) string {
	w = CleanPath(w)
	if w != "" && strings.Trim(w, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=@%+,") == "" {
		return w
	}
	return ShellQuote(w)
}

// SSHCommand is the ssh command line that reaches target, as a hint shows
// it: the target quoted, after "--" when it starts with a dash, so that ssh
// cannot read it as an option.
func SSHCommand(target string) string {
	clean := CleanPath(target)
	if strings.HasPrefix(clean, "-") {
		return "ssh -- " + ShellWord(clean)
	}
	return "ssh " + ShellWord(clean)
}

// sshGCommand is the `ssh -G` diagnostic command line for target, with "--"
// when the cleaned target begins with a dash.
func sshGCommand(target string) string {
	clean := CleanPath(target)
	if strings.HasPrefix(clean, "-") {
		return "ssh -G -- " + ShellWord(clean)
	}
	return "ssh -G " + ShellWord(clean)
}

// pathWord is a path as a word of a command: quoted, and after "./" when
// it starts with a dash, so that no program reads it as an option.
func pathWord(p string) string {
	clean := CleanPath(p)
	if strings.HasPrefix(clean, "-") {
		clean = "./" + clean
	}
	return ShellWord(clean)
}
