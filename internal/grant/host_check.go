package grant

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// TargetError carries a structured isolation spec 9.3 error code, message and
// Try hint for invalid or refused policy targets.
type TargetError struct {
	Code    string
	Message string
	Hint    string
}

func (e *TargetError) Error() string {
	if e.Hint != "" {
		return e.Message + ". Try: " + e.Hint
	}
	return e.Message
}

// HostCheckResult is the parsed and validated representation of a network
// target checked by CheckHost.
type HostCheckResult struct {
	Canonical string       // normalised target string
	Method    string       // optional HTTP method (GET, POST, ...)
	Host      string       // normalised host, wildcard suffix (with "*."), or IP/CIDR
	Port      int          // 0 when unspecified on deny, 443 when unspecified on allow
	HasPort   bool         // true when the user wrote an explicit :port
	Path      string       // optional canonical path pattern
	Wildcard  bool         // true for "*.example.com"
	Prefix    netip.Prefix // valid when IsIP is true
	IsIP      bool         // true for IP literal or CIDR
	Private   bool         // true for RFC 1918 / private IP or CIDR
	ASCIIHost string       // punycode form when input contained non-ASCII labels
}

// CheckDoor reports whether door is one of the eight policy doors (spec 7).
func CheckDoor(door string) bool {
	return api.IsValidDoor(door)
}

// NormalizeRuleTarget returns one canonical network rule target string that
// normalises the HTTP method to uppercase and host/IP to lowercase while
// preserving HTTP path case, matching CheckHost and RuleID.
func NormalizeRuleTarget(target string) string {
	trimmed := strings.TrimSpace(target)
	if chk, err := CheckHost(trimmed, true, false); err == nil {
		return chk.Canonical
	}
	return trimmed
}

// CheckHost validates a network policy target (host, host:port, wildcard,
// IP/CIDR, or "METHOD host/path") per isolation spec 7.2 and 9.3.
// RFC 1918 addresses (in 10/8, 172.16/12 or 192.168/16) pass CheckHost with
// Private=true; callers enforce host-trust gating via CheckHostGrantGate.
func CheckHost(raw string, isDeny, allowIDN bool) (HostCheckResult, error) {
	parsed, te := parseNetTarget(raw, parseTargetOptions{
		isDeny:   isDeny,
		allowIDN: allowIDN,
	})
	if te != nil {
		return HostCheckResult{}, te
	}
	host := parsed.Host
	if parsed.Kind == NetRuleWildcardHost {
		host = "*." + host
	}
	isIP := parsed.Kind == NetRulePrefix
	return HostCheckResult{
		Canonical: parsed.Canonical,
		Method:    parsed.Method,
		Host:      host,
		Port:      parsed.Port,
		HasPort:   parsed.HasPort,
		Path:      parsed.Path,
		Wildcard:  parsed.Kind == NetRuleWildcardHost,
		Prefix:    parsed.Prefix,
		IsIP:      isIP,
		Private:   isIP && isPrivatePrefix(parsed.Prefix),
		ASCIIHost: parsed.ASCIIHost,
	}, nil
}

// CheckHostGrantGate enforces the host-trust gate for private/RFC 1918 network
// targets (isolation spec 8.2 rule 7, 14.8.2, P1.12 acceptance): an RFC 1918
// address passes CheckHost, and the grant gate allows it on an own
// (trusted=true) host only.
func CheckHostGrantGate(res HostCheckResult, trustedHost bool) error {
	if !res.Private {
		return nil
	}
	if trustedHost {
		return nil
	}
	return &TargetError{
		Code:    "grant_refused",
		Message: res.Canonical + " is a private LAN address, which only an own (trusted) host may reach",
		Hint:    "Mark the host trusted with `" + brand.Name + " host set <host> trusted=true` if you control root on it.",
	}
}

// CheckDoorTarget validates target for the named door.
func CheckDoorTarget(door, target string, isDeny, allowIDN bool) (HostCheckResult, error) {
	if door == "" {
		door = string(api.DoorNet)
	}
	if !CheckDoor(door) {
		return HostCheckResult{}, &TargetError{
			Code:    "bad_door",
			Message: fmt.Sprintf("unknown policy door %q", door),
			Hint:    "Use one of: " + strings.Join(api.ValidDoors(), ", ") + ".",
		}
	}
	t := strings.TrimSpace(target)
	if t == "" {
		return HostCheckResult{}, &TargetError{
			Code:    "bad_rule",
			Message: door + " target is empty",
			Hint:    "Pass a non-empty target.",
		}
	}
	switch door {
	case string(api.DoorNet):
		return CheckHost(t, isDeny, allowIDN)
	case string(api.DoorPort):
		p, err := strconv.Atoi(t)
		if err != nil || p < 1 || p > 65535 {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("port %q must be between 1 and 65535", t),
				Hint:    "Pass a TCP port number such as 3000.",
			}
		}
		return HostCheckResult{Canonical: strconv.Itoa(p), Port: p, HasPort: true}, nil
	case string(api.DoorPaste):
		if t != "media" && t != "images-and-pdf" && t != "any" {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("paste mode %q must be media, images-and-pdf or any", t),
				Hint:    "Pass media or any.",
			}
		}
		return HostCheckResult{Canonical: t}, nil
	default:
		if strings.ContainsAny(t, "\r\n\x00") {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: door + " target contains control characters",
				Hint:    "Pass a plain single-line target.",
			}
		}
		return HostCheckResult{Canonical: t}, nil
	}
}

func isPrivatePrefix(pfx netip.Prefix) bool {
	ap, err := loadBuiltinAddrs()
	if err != nil || ap == nil {
		// Fail closed: treat addresses as private/refused if built-in ranges cannot load.
		return true
	}
	return ap.CheckPrefixPolicy(pfx, false, nil) != nil
}

// IsTargetError reports whether err is a *TargetError and returns it.
func IsTargetError(err error) (*TargetError, bool) {
	var te *TargetError
	if errors.As(err, &te) {
		return te, true
	}
	return nil, false
}
