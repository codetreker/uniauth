package uniauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// GenerateCodeVerifier returns a random PKCE verifier.
func GenerateCodeVerifier() (string, error) {
	return generateCodeVerifier(rand.Reader)
}

func generateCodeVerifier(source io.Reader) (string, error) {
	var bytes [32]byte
	if _, err := io.ReadFull(source, bytes[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes[:]), nil
}

// CodeChallengeS256 derives the S256 challenge for a PKCE verifier.
func CodeChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type NativeVerifyRequest struct {
	Provider    Provider
	IDToken     string
	Nonce       string
	AccessToken string
}

// VerifyNative verifies a provider token with the gateway.
func (c *Client) VerifyNative(ctx context.Context, input NativeVerifyRequest) (*Identity, error) {
	if ctx == nil {
		return nil, errors.New("uniauth: native verification context is required")
	}
	if (input.Provider != Google && input.Provider != Microsoft) || !validValue(input.IDToken, 8192) ||
		(input.Nonce != "" && !validValue(input.Nonce, 512)) ||
		(input.AccessToken != "" && (!validValue(input.AccessToken, 4096) || input.Provider == Google)) {
		return nil, errors.New("uniauth: invalid native verification request")
	}
	payload, _ := json.Marshal(struct {
		AppID       string   `json:"app_id,omitempty"`
		Provider    Provider `json:"provider"`
		IDToken     string   `json:"id_token"`
		Nonce       string   `json:"nonce,omitempty"`
		AccessToken string   `json:"access_token,omitempty"`
	}{c.publicAppID(), input.Provider, input.IDToken, input.Nonce, input.AccessToken})
	u := c.baseURL
	u.Path = "/auth/native"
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
