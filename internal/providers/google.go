package providers

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Google struct {
	oidcProvider
	userinfoURL string
	iosClientID string
	native      *nativeTokenVerifier
}

func NewGoogle(ctx context.Context, config Config) (*Google, error) {
	return newGoogle(ctx, config, "https://accounts.google.com")
}

func newGoogle(ctx context.Context, config Config, issuer string) (*Google, error) {
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	if config.NativeClientID != "" {
		return nil, errors.New("native client ID override is unsupported for Google")
	}
	client := boundedClient(config.HTTPClient)
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, failure("discovery", err)
	}
	var metadata struct {
		UserinfoURL string `json:"userinfo_endpoint"`
		JWKSURL     string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, failure("discovery", err)
	}
	if metadata.UserinfoURL == "" || metadata.JWKSURL == "" {
		return nil, failure("discovery", errors.New("userinfo and signing key endpoints are required"))
	}
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return &Google{oidcProvider: oidcProvider{
		oauth: oauth2.Config{ClientID: config.ClientID, ClientSecret: config.ClientSecret, RedirectURL: config.RedirectURL,
			Endpoint: endpoint, Scopes: []string{"openid", "profile", "email"}},
		client: client, verifier: provider.Verifier(&oidc.Config{ClientID: config.ClientID, SupportedSigningAlgs: []string{oidc.RS256}}),
	}, userinfoURL: metadata.UserinfoURL, iosClientID: config.IOSClientID, native: &nativeTokenVerifier{
		issuer: issuer, keys: &googleKeySet{client: client, url: metadata.JWKSURL}, clients: nativeClients(config),
	}}, nil
}

func (*Google) Name() string { return "google" }
func (p *Google) NativeConfig() NativeClientConfig {
	return NativeClientConfig{WebClientID: p.oauth.ClientID, IOSClientID: p.iosClientID}
}

func (p *Google) AuthorizationURL(request AuthorizationRequest) (string, error) {
	return p.authorization(request)
}

func (p *Google) VerifyNative(ctx context.Context, request NativeVerifyRequest) (Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, p.client.Timeout)
	defer cancel()
	return observe(ctx, "native_verify", func(ctx context.Context) (Identity, error) {
		return p.verifyNative(ctx, request)
	})
}

func (p *Google) verifyNative(ctx context.Context, request NativeVerifyRequest) (Identity, error) {
	if request.AccessToken != "" {
		return Identity{}, nativeInvalid(errors.New("Google access tokens are not accepted"))
	}
	verified, err := p.native.verify(ctx, request)
	if err != nil {
		return Identity{}, err
	}
	if verified.token.Subject == "" {
		return Identity{}, nativeInvalid(errors.New("subject is required"))
	}
	var profile struct {
		Email         *string `json:"email"`
		EmailVerified *bool   `json:"email_verified"`
		Name          *string `json:"name"`
		Picture       *string `json:"picture"`
	}
	if err := json.Unmarshal(verified.claims, &profile); err != nil {
		return Identity{}, nativeInvalid(err)
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, failure("identity verification", err)
	}
	return Identity{Provider: p.Name(), ID: p.Name() + ":" + verified.token.Subject,
		Email: nilIfEmpty(profile.Email), EmailVerified: profile.EmailVerified,
		Name: nilIfEmpty(profile.Name), AvatarURL: nilIfEmpty(profile.Picture),
		Origin: map[string]json.RawMessage{"id_token_claims": verified.claims}}, nil
}

func (p *Google) Exchange(ctx context.Context, request ExchangeRequest) (Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, p.client.Timeout)
	defer cancel()
	token, idToken, claims, err := p.exchange(ctx, request)
	if err != nil {
		return Identity{}, err
	}
	userinfo, _, _, err := fetch(ctx, p.client, p.userinfoURL, token.AccessToken)
	if err != nil {
		return Identity{}, failure("userinfo retrieval", err)
	}
	fields, err := jsonObject(userinfo)
	if err != nil {
		return Identity{}, failure("userinfo retrieval", err)
	}
	subject, err := nonemptyString(fields["sub"])
	if err != nil || subject != idToken.Subject {
		return Identity{}, failure("identity verification", errors.New("userinfo subject does not match ID token"))
	}
	var profile struct {
		Email         *string `json:"email"`
		EmailVerified *bool   `json:"email_verified"`
		Name          *string `json:"name"`
		Picture       *string `json:"picture"`
	}
	if err := json.Unmarshal(userinfo, &profile); err != nil {
		return Identity{}, failure("identity normalization", err)
	}
	return Identity{Provider: p.Name(), ID: p.Name() + ":" + idToken.Subject,
		Email: nilIfEmpty(profile.Email), EmailVerified: profile.EmailVerified,
		Name: nilIfEmpty(profile.Name), AvatarURL: nilIfEmpty(profile.Picture),
		Origin: map[string]json.RawMessage{"id_token_claims": claims, "userinfo": userinfo}}, nil
}
