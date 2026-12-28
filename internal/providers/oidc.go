package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type tokenVerifier interface {
	Verify(context.Context, string) (*oidc.IDToken, error)
}

type oidcProvider struct {
	oauth    oauth2.Config
	client   *http.Client
	verifier tokenVerifier
}

type nativeTokenVerifier struct {
	issuer  string
	keys    oidc.KeySet
	clients []string
}

type nativeCallKeySet struct {
	keys oidc.KeySet
	err  error
}

func (s *nativeCallKeySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	payload, err := s.keys.VerifySignature(ctx, token)
	s.err = err
	return payload, err
}

func nativeInvalid(err error) error {
	return failure("identity verification", errors.Join(ErrInvalidToken, err))
}

func (v *nativeTokenVerifier) verify(ctx context.Context, request NativeVerifyRequest) (verifiedToken, error) {
	if err := ctx.Err(); err != nil {
		return verifiedToken{}, failure("identity verification", err)
	}
	call := &nativeCallKeySet{keys: v.keys}
	verifier := oidc.NewVerifier(v.issuer, call, &oidc.Config{SkipClientIDCheck: true, SupportedSigningAlgs: []string{oidc.RS256}})
	token, err := verifier.Verify(ctx, request.IDToken)
	if err != nil {
		var msErr *microsoftVerifyError
		var fetchErr *keyFetchError
		if errors.As(call.err, &fetchErr) || (errors.As(call.err, &msErr) && msErr.category == "key_fetch") {
			return verifiedToken{}, failure("identity verification", errors.Join(err, call.err))
		}
		return verifiedToken{}, nativeInvalid(errors.Join(err, call.err))
	}
	var claims json.RawMessage
	if err := token.Claims(&claims); err != nil {
		return verifiedToken{}, nativeInvalid(err)
	}
	fields, err := jsonObject(claims)
	if err != nil {
		return verifiedToken{}, nativeInvalid(err)
	}
	if token.Subject == "" || token.Nonce != request.Nonce {
		return verifiedToken{}, nativeInvalid(errors.New("subject or nonce is invalid"))
	}
	for _, name := range []string{"nonce", "at_hash"} {
		if raw, ok := fields[name]; ok {
			if _, err := requiredString(raw); err != nil {
				return verifiedToken{}, nativeInvalid(err)
			}
		}
	}
	var issuedAt int64
	if err := json.Unmarshal(fields["iat"], &issuedAt); err != nil || issuedAt <= 0 || token.IssuedAt.After(time.Now().Add(time.Minute)) || !token.Expiry.After(token.IssuedAt) {
		return verifiedToken{}, nativeInvalid(errors.New("issued-at claim is invalid"))
	}
	matched := false
	for _, audience := range token.Audience {
		if slices.Contains(v.clients, audience) {
			matched = true
			break
		}
	}
	if !matched {
		return verifiedToken{}, nativeInvalid(errors.New("audience does not match an allowed client"))
	}
	if raw, ok := fields["azp"]; ok {
		azp, err := nonemptyString(raw)
		if err != nil || !slices.Contains(v.clients, azp) {
			return verifiedToken{}, nativeInvalid(errors.New("authorized party does not match an allowed client"))
		}
	} else if len(token.Audience) > 1 {
		return verifiedToken{}, nativeInvalid(errors.New("multiple audiences require an authorized party"))
	}
	if request.AccessToken != "" && token.AccessTokenHash != "" {
		if err := token.VerifyAccessToken(request.AccessToken); err != nil {
			return verifiedToken{}, nativeInvalid(err)
		}
	}
	return verifiedToken{token: token, claims: claims}, nil
}

func requiredString(raw json.RawMessage) (string, error) {
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	if value == nil {
		return "", errors.New("string claim cannot be null")
	}
	return *value, nil
}

func nativeClients(config Config) []string {
	clients := []string{config.ClientID}
	for _, id := range []string{config.IOSClientID, config.NativeClientID} {
		if id != "" && !slices.Contains(clients, id) {
			clients = append(clients, id)
		}
	}
	for _, id := range config.NativeClientIDs {
		if !slices.Contains(clients, id) {
			clients = append(clients, id)
		}
	}
	return clients
}

func (p *oidcProvider) authorization(request AuthorizationRequest, options ...oauth2.AuthCodeOption) (string, error) {
	if err := validateAuthorization(request, true); err != nil {
		return "", err
	}
	options = append(options, oauth2.S256ChallengeOption(request.CodeVerifier), oauth2.SetAuthURLParam("nonce", request.Nonce))
	return p.oauth.AuthCodeURL(request.State, options...), nil
}

func (p *oidcProvider) exchange(ctx context.Context, request ExchangeRequest) (*oauth2.Token, *oidc.IDToken, json.RawMessage, error) {
	if err := validateExchange(request, true); err != nil {
		return nil, nil, nil, failure("exchange", err)
	}
	token, err := observe(ctx, "token_exchange", func(ctx context.Context) (*oauth2.Token, error) {
		token, err := p.oauth.Exchange(oidc.ClientContext(ctx, p.client), request.Code, oauth2.VerifierOption(request.CodeVerifier))
		if err != nil {
			return nil, err
		}
		if token.AccessToken == "" || (token.TokenType != "Bearer" && token.TokenType != "bearer") {
			return nil, errors.New("bearer access token is required")
		}
		return token, nil
	})
	if err != nil {
		return nil, nil, nil, failure("token exchange", err)
	}
	verified, err := observe(ctx, "identity_verification", func(ctx context.Context) (verifiedToken, error) {
		return p.verify(ctx, token, request.ExpectedNonce)
	})
	if err != nil {
		return nil, nil, nil, failure("identity verification", err)
	}
	return token, verified.token, verified.claims, nil
}

type verifiedToken struct {
	token  *oidc.IDToken
	claims json.RawMessage
}

func (p *oidcProvider) verify(ctx context.Context, token *oauth2.Token, expectedNonce string) (verifiedToken, error) {
	rawToken, ok := token.Extra("id_token").(string)
	if !ok || rawToken == "" {
		return verifiedToken{}, errors.New("ID token is required")
	}
	idToken, err := p.verifier.Verify(ctx, rawToken)
	if err != nil {
		return verifiedToken{}, err
	}
	if idToken.Subject == "" || idToken.Nonce != expectedNonce {
		return verifiedToken{}, errors.New("subject or nonce is invalid")
	}
	var claims json.RawMessage
	if err := idToken.Claims(&claims); err != nil {
		return verifiedToken{}, err
	}
	fields, err := jsonObject(claims)
	if err != nil {
		return verifiedToken{}, err
	}
	var issuedAt int64
	if err := json.Unmarshal(fields["iat"], &issuedAt); err != nil || issuedAt <= 0 || idToken.IssuedAt.After(time.Now().Add(time.Minute)) || !idToken.Expiry.After(idToken.IssuedAt) {
		return verifiedToken{}, errors.New("issued-at claim is invalid")
	}
	if rawAZP, exists := fields["azp"]; exists {
		azp, err := nonemptyString(rawAZP)
		if err != nil || azp != p.oauth.ClientID {
			return verifiedToken{}, errors.New("authorized party does not match client")
		}
	} else if len(idToken.Audience) > 1 {
		return verifiedToken{}, errors.New("multiple audiences require an authorized party")
	}
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
			return verifiedToken{}, err
		}
	}
	return verifiedToken{token: idToken, claims: claims}, nil
}
