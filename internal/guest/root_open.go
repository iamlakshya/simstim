package guest

import (
	"errors"
	"fmt"
	"strings"
)

var errNotRegularFile = errors.New("not a regular file")

func splitCleanRelParts(rel string) ([]string, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, 0) {
		return nil, fmt.Errorf("invalid relative path %q", rel)
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("invalid relative path %q", rel)
		}
	}
	return parts, nil
}
