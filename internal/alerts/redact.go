package alerts

import (
	"net/url"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// Hidden stands in for a secret in a redacted config.
const Hidden = "(hidden)"

// Redact hides every secret in c: tokens, header values, and the path and
// query of each address, which for ntfy topics and chat webhooks are the
// secret. Commands are kept, so keep secrets out of them.
func Redact(c api.AlertsConfig) api.AlertsConfig {
	out := c
	out.Destinations = make([]api.AlertDestination, len(c.Destinations))
	for i, d := range c.Destinations {
		if d.Token != "" {
			d.Token = Hidden
		}
		if d.URL != "" {
			d.URL = RedactURL(d.URL)
		}
		if d.Click != "" {
			d.Click = RedactClickURL(d.Click)
		}
		if len(d.Headers) > 0 {
			h := make(map[string]string, len(d.Headers))
			for k := range d.Headers {
				h[k] = Hidden
			}
			d.Headers = h
		}
		out.Destinations[i] = d
	}
	return out
}

// RedactURL keeps an address's scheme and host, and hides the rest.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Hidden
	}
	s := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		s += "/…"
	}
	return s
}

// RedactClickURL keeps an SSH click link's user and host visible while hiding
// path and query parts on other schemes.
func RedactClickURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "") {
		return Hidden
	}
	if strings.EqualFold(u.Scheme, "ssh") && u.Host != "" {
		s := "ssh://"
		if u.User != nil && u.User.Username() != "" {
			s += u.User.Username() + "@"
		}
		s += u.Host
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			s += "/…"
		}
		return s
	}
	if u.Host == "" {
		return u.Scheme + ":…"
	}
	return RedactURL(raw)
}
