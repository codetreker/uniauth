package apps

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func validateInput(input AppInput) error {
	if input.Name == "" || input.Name != strings.TrimSpace(input.Name) || !utf8.ValidString(input.Name) || len(input.Name) > 128 {
		return fmt.Errorf("%w: name must contain 1 to 128 bytes without surrounding whitespace", ErrInvalid)
	}
	if len(input.AuthMethods) == 0 || len(input.AuthMethods) > 3 {
		return fmt.Errorf("%w: one to three authentication methods are required", ErrInvalidAuthMethods)
	}
	methods := make(map[string]bool, len(input.AuthMethods))
	for _, method := range input.AuthMethods {
		switch method {
		case AuthMethodSecret, AuthMethodPKCE, AuthMethodPublicNative:
		default:
			return fmt.Errorf("%w: unknown authentication method", ErrInvalidAuthMethods)
		}
		if methods[method] {
			return fmt.Errorf("%w: duplicate authentication method", ErrInvalidAuthMethods)
		}
		methods[method] = true
	}
	if input.RedirectURIs == nil || len(input.RedirectURIs) > 16 || (len(input.RedirectURIs) == 0 && (methods[AuthMethodSecret] || methods[AuthMethodPKCE])) {
		return fmt.Errorf("%w: authentication methods require one to sixteen redirect URIs", ErrInvalid)
	}
	seen := make(map[string]bool, len(input.RedirectURIs))
	for _, uri := range input.RedirectURIs {
		if seen[uri] {
			return fmt.Errorf("%w: duplicate redirect URI", ErrInvalid)
		}
		seen[uri] = true
		if err := ValidateRedirectURI(uri); err != nil {
			return err
		}
	}
	if len(input.Providers) == 0 || len(input.Providers) > 3 {
		return fmt.Errorf("%w: one to three providers are required", ErrInvalid)
	}
	seen = make(map[string]bool, len(input.Providers))
	for _, provider := range input.Providers {
		switch provider {
		case "microsoft", "google", "github":
		default:
			return fmt.Errorf("%w: unknown provider", ErrInvalid)
		}
		if seen[provider] {
			return fmt.Errorf("%w: duplicate provider", ErrInvalid)
		}
		seen[provider] = true
	}
	return nil
}

func validateSecretInput(input SecretInput) error {
	if input.Name == "" || input.Name != strings.TrimSpace(input.Name) || !utf8.ValidString(input.Name) || len(input.Name) > 128 || strings.ContainsAny(input.Name, "\r\n") {
		return fmt.Errorf("%w: secret name must contain 1 to 128 UTF-8 bytes without surrounding whitespace or line breaks", ErrInvalid)
	}
	if !utf8.ValidString(input.Description) || len(input.Description) > 4096 {
		return fmt.Errorf("%w: secret description must contain at most 4096 UTF-8 bytes", ErrInvalid)
	}
	return nil
}

// ValidateRedirectURI checks the syntax accepted for registered callbacks.
func ValidateRedirectURI(raw string) error {
	if raw == "" || len(raw) > 2048 || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: redirect URI must contain 1 to 2048 UTF-8 bytes without control characters", ErrInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: parse redirect URI: %w", ErrInvalid, err)
	}
	if u.Opaque != "" || u.User != nil || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: redirect URI excludes opaque URLs, credentials and fragments", ErrInvalid)
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		if u.Hostname() == "" {
			return fmt.Errorf("%w: HTTP redirect URI requires a host", ErrInvalid)
		}
	} else {
		scheme, _, found := strings.Cut(raw, ":")
		if !found || scheme == "" || scheme[0] < 'a' || scheme[0] > 'z' {
			return fmt.Errorf("%w: invalid custom redirect scheme", ErrInvalid)
		}
		for _, c := range scheme[1:] {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-') {
				return fmt.Errorf("%w: invalid custom redirect scheme", ErrInvalid)
			}
		}
		switch scheme {
		case "javascript", "data", "vbscript", "blob", "file", "about", "ftp", "ws", "wss", "mailto", "tel":
			return fmt.Errorf("%w: prohibited redirect scheme", ErrInvalid)
		}
		if u.Host == "" && (!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//")) {
			return fmt.Errorf("%w: custom redirect URI requires an authority or absolute path", ErrInvalid)
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: parse redirect query: %w", ErrInvalid, err)
	}
	for _, reserved := range []string{"code", "state", "error"} {
		if _, exists := query[reserved]; exists {
			return fmt.Errorf("%w: reserved redirect query parameter", ErrInvalid)
		}
	}
	return nil
}

// MatchRedirectURI permits dynamic ports only for registered HTTP loopback callbacks without a port.
func MatchRedirectURI(registered []string, candidate string) bool {
	if slices.Contains(registered, candidate) {
		return true
	}
	if ValidateRedirectURI(candidate) != nil {
		return false
	}
	cand, _ := url.Parse(candidate)
	if cand.Scheme != "http" || !loopbackHost(cand.Hostname()) || strings.HasSuffix(cand.Host, ":") {
		return false
	}
	if port := cand.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	for _, raw := range registered {
		if ValidateRedirectURI(raw) != nil {
			continue
		}
		reg, _ := url.Parse(raw)
		if reg.Scheme == "http" && reg.Hostname() == cand.Hostname() && reg.Port() == "" && !strings.HasSuffix(reg.Host, ":") && reg.EscapedPath() == cand.EscapedPath() && reg.RawQuery == cand.RawQuery {
			return true
		}
	}
	return false
}

func loopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}
