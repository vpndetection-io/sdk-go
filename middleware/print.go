package middleware

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

const hidden = "[redacted]"

// Format prints the options with APIKey, and a user and password in BaseURL,
// hidden, so that logging them gives neither away. A type that embeds Options,
// an adapter's included, prints as the Options it embeds, unless it has a
// Format of its own. fmt cannot call a method through an unexported field, so a
// struct holding Options in one still prints them whole.
func (o Options[Req]) Format(state fmt.State, verb rune) {
	// The same fields without this method, or printing them would come back here.
	type options Options[Req]
	shown := options(o)
	if shown.APIKey != "" {
		shown.APIKey = hidden
	}
	shown.BaseURL = withoutLogin(shown.BaseURL)
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), shown)
}

// withoutLogin is a base URL that can be printed. One the client would refuse
// may hold a password with no @ in sight, its host left off, and one with an @
// or %40 that is not part of a user and password may still hold one, so none of
// either is printed. A password of digits with the host left off reads as a
// port, so neither is a port on a bare name such as http://proxy:8080, which
// could as well be a user and password. A user name with a dot still prints.
func withoutLogin(baseURL string) string {
	if baseURL == "" {
		return ""
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return hidden
	}
	if parsed.User == nil && parsed.Port() != "" && bareName(parsed.Hostname()) {
		return hidden
	}
	if !holdsAt(baseURL) {
		return baseURL
	}
	if parsed.User == nil {
		return hidden
	}
	parsed.User = nil
	// A password with a bare @ and then a /, ? or # leaves the rest of itself
	// after the host.
	if shown := parsed.String(); !holdsAt(shown) {
		return shown
	}
	return hidden
}

// bareName reports whether host is one label that is neither localhost nor an
// IP address, which is what a user name looks like.
func bareName(host string) bool {
	_, err := netip.ParseAddr(host)
	return err != nil && !strings.Contains(host, ".") && !strings.EqualFold(host, "localhost")
}

func holdsAt(text string) bool {
	return strings.Contains(text, "@") || strings.Contains(text, "%40")
}
