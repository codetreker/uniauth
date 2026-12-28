package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Identity contains a stable provider identity and normalized profile fields.
// Origin preserves upstream identity sources without OAuth credentials.
type Identity struct {
	Provider      string                     `json:"provider"`
	ID            string                     `json:"id"`
	Email         *string                    `json:"email"`
	EmailVerified *bool                      `json:"email_verified"`
	Name          *string                    `json:"name"`
	AvatarURL     *string                    `json:"avatar_url"`
	Origin        map[string]json.RawMessage `json:"origin"`
}

func nilIfEmpty(value *string) *string {
	if value == nil || *value == "" {
		return nil
	}
	return value
}

type AuthorizationRequest struct {
	State        string
	Nonce        string
	CodeVerifier string
}

type ExchangeRequest struct {
	Code          string
	ExpectedNonce string
	CodeVerifier  string
}

type Provider interface {
	Name() string
	AuthorizationURL(AuthorizationRequest) (string, error)
	Exchange(context.Context, ExchangeRequest) (Identity, error)
}

var ErrInvalidToken = errors.New("invalid identity token")

type NativeVerifyRequest struct {
	IDToken     string
	Nonce       string
	AccessToken string
}

type NativeClientConfig struct {
	ClientID    string `json:"client_id,omitempty"`
	WebClientID string `json:"web_client_id,omitempty"`
	IOSClientID string `json:"ios_client_id,omitempty"`
}

type NativeVerifier interface {
	VerifyNative(context.Context, NativeVerifyRequest) (Identity, error)
	NativeConfig() NativeClientConfig
}

type Config struct {
	ClientID        string
	ClientSecret    string
	RedirectURL     string
	IOSClientID     string
	NativeClientID  string
	NativeClientIDs []string
	HTTPClient      *http.Client
}

// Error exposes a safe operation label while retaining the underlying cause.
type Error struct {
	Operation string
	Cause     error
}

func (e *Error) Error() string { return "provider " + e.Operation + " failed" }
func (e *Error) Unwrap() error { return e.Cause }

func failure(operation string, cause error) error {
	return &Error{Operation: operation, Cause: cause}
}

func validateConfig(config Config) error {
	if config.ClientID == "" || config.ClientSecret == "" {
		return errors.New("provider client ID and secret are required")
	}
	if strings.TrimSpace(config.IOSClientID) != config.IOSClientID || strings.TrimSpace(config.NativeClientID) != config.NativeClientID {
		return errors.New("native client IDs must not contain surrounding whitespace")
	}
	seen := make(map[string]bool, len(config.NativeClientIDs))
	for _, id := range config.NativeClientIDs {
		if id == "" || strings.TrimSpace(id) != id || seen[id] {
			return errors.New("native client IDs must be nonempty, unpadded and unique")
		}
		seen[id] = true
	}
	redirect, err := url.Parse(config.RedirectURL)
	if err != nil || redirect.Host == "" || redirect.User != nil || redirect.Fragment != "" || (redirect.Scheme != "https" && redirect.Scheme != "http") {
		return errors.New("provider redirect URL is invalid")
	}
	if config.HTTPClient == nil || config.HTTPClient.Timeout <= 0 || config.HTTPClient.Timeout > time.Minute {
		return errors.New("provider HTTP client needs a timeout between zero and one minute")
	}
	return nil
}

func validateAuthorization(request AuthorizationRequest, oidc bool) error {
	if request.State == "" || !validVerifier(request.CodeVerifier) || (oidc && request.Nonce == "") {
		return errors.New("invalid authorization request")
	}
	return nil
}

func validateExchange(request ExchangeRequest, oidc bool) error {
	if request.Code == "" || !validVerifier(request.CodeVerifier) || (oidc && request.ExpectedNonce == "") {
		return errors.New("invalid exchange request")
	}
	return nil
}

func validVerifier(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}
