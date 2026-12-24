// Package uniauth connects product clients to the UniAuth login
// gateway. Products own browser-bound login state, users, and login sessions.
package uniauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Provider string

const (
	Microsoft Provider = "microsoft"
	Google    Provider = "google"
	GitHub    Provider = "github"
)

type Config struct {
	BaseURL           string
	AppID             string
	AppSecret         string
	Public            bool
	AllowLoopbackHTTP bool
	// HTTPClient is copied; its transport, cookie jar, and timeout remain in use.
	// Redirects are disabled on the copy. A nil client selects a 30-second timeout.
	HTTPClient *http.Client
}

// Client is safe for concurrent use when its supplied HTTP transport and jar are.
type Client struct {
	baseURL    url.URL
	appID      string
	appSecret  string
	public     bool
	httpClient http.Client
}

// New requires an HTTPS origin and App ID. Confidential clients require an
// App Secret; public clients must omit it. Loopback HTTP requires explicit opt-in.
func New(config Config) (*Client, error) {
	baseURL, err := validateBaseURL(config.BaseURL, config.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	if !validValue(config.AppID, 128) || strings.Contains(config.AppID, ":") {
		return nil, errors.New("uniauth: App ID requires 1 to 128 UTF-8 bytes without a colon")
	}
	if config.Public && config.AppSecret != "" {
		return nil, errors.New("uniauth: public clients cannot use an App Secret")
	}
	if !config.Public && !validValue(config.AppSecret, 512) {
		return nil, errors.New("uniauth: App Secret requires 1 to 512 UTF-8 bytes")
	}
	httpClient := http.Client{Timeout: 30 * time.Second}
	if config.HTTPClient != nil {
		httpClient = *config.HTTPClient
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{baseURL: *baseURL, appID: config.AppID, appSecret: config.AppSecret, public: config.Public, httpClient: httpClient}, nil
}

// GenerateState returns 32 cryptographically random bytes encoded as unpadded
// URL-safe Base64. The product must bind it to the initiating browser.
func GenerateState() string {
	bytes := make([]byte, 32)
	_, _ = rand.Read(bytes)
	return base64.RawURLEncoding.EncodeToString(bytes)
}

type AuthorizationRequest struct {
	Provider            Provider
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
}

// AuthorizationURL validates the request locally and preserves RedirectURI as
// supplied. Registration and provider availability are checked by the gateway.
func (c *Client) AuthorizationURL(request AuthorizationRequest) (string, error) {
	if !supportedProvider(request.Provider) {
		return "", errors.New("uniauth: unsupported provider")
	}
	if err := validateRedirectURI(request.RedirectURI); err != nil {
		return "", err
	}
	if !validValue(request.State, 2048) {
		return "", errors.New("uniauth: state requires 1 to 2048 UTF-8 bytes")
	}
	if request.CodeChallenge != "" || request.CodeChallengeMethod != "" {
		if !validCodeChallenge(request.CodeChallenge) || request.CodeChallengeMethod != "S256" {
			return "", errors.New("uniauth: PKCE requires a valid challenge and S256 method")
		}
	}
	if c.public && request.CodeChallenge == "" {
		return "", errors.New("uniauth: public authorization requires PKCE")
	}
	u := c.baseURL
	u.Path = "/auth/authorize"
	query := url.Values{"app_id": {c.appID}, "provider": {string(request.Provider)}, "redirect_uri": {request.RedirectURI}, "state": {request.State}}
	if request.CodeChallenge != "" {
		query.Set("code_challenge", request.CodeChallenge)
		query.Set("code_challenge_method", request.CodeChallengeMethod)
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// Identity requires all seven gateway fields. Nullable profile values remain
// nil when null; non-null values are preserved without normalization. Origin
// retains source JSON without imposing provider-specific field requirements.
type Identity struct {
	Provider      Provider                   `json:"provider"`
	ID            string                     `json:"id"`
	Email         *string                    `json:"email"`
	EmailVerified *bool                      `json:"email_verified"`
	Name          *string                    `json:"name"`
	AvatarURL     *string                    `json:"avatar_url"`
	Origin        map[string]json.RawMessage `json:"origin"`
	// RawJSON contains the complete response bytes, including unknown envelope fields.
	RawJSON json.RawMessage `json:"-"`
}

// Retrieve makes one POST and never follows redirects or retries. The product
// must atomically consume its browser-bound pending state before calling it.
// The gateway consumes a valid result before responding; a lost response requires
// a new login. Context, transport, and body errors retain their original causes.
func (c *Client) Retrieve(ctx context.Context, code string) (*Identity, error) {
	if c.public {
		return nil, errors.New("uniauth: public clients must use ResultWithPKCE")
	}
	return c.retrieve(ctx, code, "")
}

// ResultWithPKCE retrieves a result using the same one-time semantics as Retrieve.
// Public clients require a verifier; confidential clients may omit it for results
// that were created without PKCE.
func (c *Client) ResultWithPKCE(ctx context.Context, code, codeVerifier string) (*Identity, error) {
	if (c.public || codeVerifier != "") && !validCodeVerifier(codeVerifier) {
		return nil, errors.New("uniauth: invalid PKCE verifier")
	}
	return c.retrieve(ctx, code, codeVerifier)
}

func (c *Client) retrieve(ctx context.Context, code, codeVerifier string) (*Identity, error) {
	if ctx == nil {
		return nil, errors.New("uniauth: retrieval context is required")
	}
	if !validValue(code, 512) {
		return nil, errors.New("uniauth: result code requires 1 to 512 UTF-8 bytes")
	}
	payload, _ := json.Marshal(struct {
		AppID        string `json:"app_id,omitempty"`
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier,omitempty"`
	}{AppID: c.publicAppID(), Code: code, CodeVerifier: codeVerifier})
	u := c.baseURL
	u.Path = "/auth/result"
	// A streaming reader leaves GetBody nil. Even transports that use replayable
	// requests cannot replay this one-time claim after a partial network failure.
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), io.NopCloser(strings.NewReader(string(payload))))
	if err != nil {
		return nil, &RequestError{Cause: err}
	}
	c.authenticate(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, &RequestError{Cause: err}
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if cause := errors.Join(readErr, closeErr); cause != nil {
		return nil, &ProtocolError{StatusCode: response.StatusCode, RequestID: response.Header.Get("X-Request-ID"), Reason: "response_body", Cause: cause}
	}
	return parseResponse(response.StatusCode, response.Header, body)
}

func (c *Client) publicAppID() string {
	if c.public {
		return c.appID
	}
	return ""
}

func (c *Client) authenticate(request *http.Request) {
	if !c.public {
		request.SetBasicAuth(c.appID, c.appSecret)
	}
}
