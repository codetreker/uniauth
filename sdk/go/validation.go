package uniauth

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

func validValue(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value)
}

func supportedProvider(provider Provider) bool {
	return provider == Microsoft || provider == Google || provider == GitHub
}

func validateBaseURL(raw string, allowLoopbackHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !utf8.ValidString(raw) || u.Hostname() == "" || u.Opaque != "" || u.User != nil || strings.ContainsAny(raw, "?#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return nil, errors.New("uniauth: BaseURL must be an origin without credentials, query, or fragment")
	}
	if !allowedScheme(u, allowLoopbackHTTP) {
		return nil, errors.New("uniauth: BaseURL requires HTTPS or explicitly enabled loopback HTTP")
	}
	return u, nil
}

func validateRedirectURI(raw string) error {
	if !validValue(raw, 2048) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return errors.New("uniauth: callback URL requires 1 to 2048 UTF-8 bytes")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || strings.Contains(raw, "#") {
		return errors.New("uniauth: callback URL excludes opaque URLs, credentials and fragments")
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		if u.Hostname() == "" {
			return errors.New("uniauth: HTTP callback URL requires a host")
		}
	} else {
		scheme, _, found := strings.Cut(raw, ":")
		if !found || scheme == "" || scheme[0] < 'a' || scheme[0] > 'z' {
			return errors.New("uniauth: invalid custom callback scheme")
		}
		for _, c := range scheme[1:] {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-') {
				return errors.New("uniauth: invalid custom callback scheme")
			}
		}
		switch scheme {
		case "javascript", "data", "vbscript", "blob", "file", "about", "ftp", "ws", "wss", "mailto", "tel":
			return errors.New("uniauth: prohibited callback scheme")
		}
		if u.Host == "" && (!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//")) {
			return errors.New("uniauth: custom callback requires an authority or absolute path")
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("uniauth: callback query is invalid")
	}
	for _, name := range []string{"code", "state", "error"} {
		if _, exists := query[name]; exists {
			return errors.New("uniauth: callback query contains a reserved parameter")
		}
	}
	return nil
}

func allowedScheme(u *url.URL, allowLoopbackHTTP bool) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" || !allowLoopbackHTTP {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

func validCodeChallenge(value string) bool { return validPKCE(value, false) }
func validCodeVerifier(value string) bool  { return validPKCE(value, true) }

func validPKCE(value string, verifier bool) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || verifier && (c == '.' || c == '~')) {
			return false
		}
	}
	return true
}
