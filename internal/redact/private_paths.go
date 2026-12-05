package redact

import (
	"slices"
	"strings"
)

var privateHomeFolders = []string{
	".ssh",
	".aws",
	".config",
	".gnupg",
	".kube",
	".docker",
	"Library/Keychains",
}

// PrivateHomeFolders returns the home-relative folders whose contents must
// neither be uploaded by the paste/mirror guard nor retained in saved images
// (spec 7.6 and 21.3).
func PrivateHomeFolders() []string {
	return slices.Clone(privateHomeFolders)
}

// PrivateNamePattern returns the matching private filename pattern for name
// (such as ".env", ".env.*", "*.pem", "*.key", "id_*", or "credentials*"), or
// "" when the filename is not private. Comparison uses Unicode case folding so
// case-insensitive filesystems cannot bypass the rule.
func PrivateNamePattern(name string) string {
	switch {
	case strings.EqualFold(name, ".env"):
		return ".env"
	case foldPrefix(name, ".env.") && !IsEnvTemplateName(name):
		return ".env.*"
	case foldSuffix(name, ".pem"):
		return "*.pem"
	case foldSuffix(name, ".key"):
		return "*.key"
	case foldPrefix(name, "id_"):
		return "id_*"
	case foldPrefix(name, "credentials"):
		return "credentials*"
	default:
		return ""
	}
}

// IsPrivateName reports whether name matches a private filename pattern.
func IsPrivateName(name string) bool {
	return PrivateNamePattern(name) != ""
}

// IsEnvTemplateName reports whether a .env.* file is one of the three template
// names that by custom hold no secret (question 109).
func IsEnvTemplateName(name string) bool {
	for _, t := range []string{".env.example", ".env.sample", ".env.template"} {
		if strings.EqualFold(name, t) {
			return true
		}
	}
	return false
}

func foldPrefix(s, prefix string) bool {
	r, p := []rune(s), []rune(prefix)
	return len(r) >= len(p) && strings.EqualFold(string(r[:len(p)]), prefix)
}

func foldSuffix(s, suffix string) bool {
	r, p := []rune(s), []rune(suffix)
	return len(r) >= len(p) && strings.EqualFold(string(r[len(r)-len(p):]), suffix)
}
