package providers

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/oauth2"
)

const microsoftTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
const microsoftNativeIssuer = microsoftIssuerPrefix + microsoftTenant + "/v2.0"
const microsoftNativeJWKS = "https://login.microsoftonline.com/consumers/discovery/v2.0/keys"
const microsoftEnrichmentTimeout = 3 * time.Second

type Microsoft struct {
	oidcProvider
	profileURL        string
	photoURL          string
	enrichmentTimeout time.Duration
	nativeClientID    string
	native            *nativeTokenVerifier
}

func NewMicrosoft(ctx context.Context, config Config) (*Microsoft, error) {
	return newMicrosoftWithNativeKeys(ctx, config, "https://login.microsoftonline.com/common/discovery/v2.0/keys", microsoftNativeJWKS, oauth2.Endpoint{
		AuthURL:   "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		TokenURL:  "https://login.microsoftonline.com/common/oauth2/v2.0/token",
		AuthStyle: oauth2.AuthStyleInParams,
	}, "https://graph.microsoft.com/v1.0/me", "https://graph.microsoft.com/v1.0/me/photo/$value")
}

func newMicrosoft(ctx context.Context, config Config, jwksURL string, endpoint oauth2.Endpoint, profileURL, photoURL string) (*Microsoft, error) {
	return newMicrosoftWithNativeKeys(ctx, config, jwksURL, jwksURL, endpoint, profileURL, photoURL)
}

func newMicrosoftWithNativeKeys(_ context.Context, config Config, jwksURL, nativeJWKSURL string, endpoint oauth2.Endpoint, profileURL, photoURL string) (*Microsoft, error) {
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	if config.IOSClientID != "" {
		return nil, errors.New("iOS client ID is unsupported for Microsoft")
	}
	client := boundedClient(config.HTTPClient)
	keySet := &microsoftKeySet{client: client, url: jwksURL}
	return &Microsoft{
		oidcProvider: oidcProvider{
			oauth: oauth2.Config{ClientID: config.ClientID, ClientSecret: config.ClientSecret, RedirectURL: config.RedirectURL,
				Endpoint: endpoint, Scopes: []string{"openid", "profile", "email", "https://graph.microsoft.com/User.Read"}},
			client:   client,
			verifier: &microsoftVerifier{keys: keySet, clientID: config.ClientID},
		},
		profileURL: profileURL, photoURL: photoURL, enrichmentTimeout: microsoftEnrichmentTimeout,
		nativeClientID: config.NativeClientID,
		native:         &nativeTokenVerifier{issuer: microsoftNativeIssuer, keys: &microsoftKeySet{client: client, url: nativeJWKSURL}, clients: nativeClients(config)},
	}, nil
}

func (*Microsoft) Name() string { return "microsoft" }
func (p *Microsoft) NativeConfig() NativeClientConfig {
	clientID := p.nativeClientID
	if clientID == "" {
		clientID = p.oauth.ClientID
	}
	return NativeClientConfig{ClientID: clientID}
}

func (p *Microsoft) AuthorizationURL(request AuthorizationRequest) (string, error) {
	return p.authorization(request, oauth2.SetAuthURLParam("prompt", "select_account"))
}

func (p *Microsoft) VerifyNative(ctx context.Context, request NativeVerifyRequest) (Identity, error) {
	verifyCtx, cancel := context.WithTimeout(ctx, p.client.Timeout)
	identity, err := observe(verifyCtx, "native_verify", func(ctx context.Context) (Identity, error) {
		return p.verifyNative(ctx, request)
	})
	cancel()
	if err != nil {
		return Identity{}, err
	}
	if request.AccessToken != "" {
		enrichmentCtx, cancel := context.WithTimeout(ctx, p.enrichmentTimeout)
		var unavailable []string
		identity, unavailable = p.enrich(enrichmentCtx, request.AccessToken, identity)
		cancel()
		if len(unavailable) != 0 && ctx.Err() == nil {
			warnMicrosoftEnrichment(ctx, unavailable)
		}
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, failure("identity verification", err)
	}
	return identity, nil
}

func (p *Microsoft) verifyNative(ctx context.Context, request NativeVerifyRequest) (Identity, error) {
	verified, err := p.native.verify(ctx, request)
	if err != nil {
		return Identity{}, err
	}
	fields, err := jsonObject(verified.claims)
	if err != nil {
		return Identity{}, nativeInvalid(err)
	}
	tenant, err := nonemptyString(fields["tid"])
	if err != nil || tenant != microsoftTenant {
		return Identity{}, nativeInvalid(errors.New("personal Microsoft tenant is required"))
	}
	objectID, err := nonemptyString(fields["oid"])
	if err != nil {
		return Identity{}, nativeInvalid(err)
	}
	var profile struct {
		Email *string `json:"email"`
		Name  *string `json:"name"`
	}
	if err := json.Unmarshal(verified.claims, &profile); err != nil {
		return Identity{}, nativeInvalid(err)
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, failure("identity verification", err)
	}
	return Identity{Provider: p.Name(), ID: "msft:" + objectID + "@" + tenant,
		Email: nilIfEmpty(profile.Email), Name: nilIfEmpty(profile.Name),
		Origin: map[string]json.RawMessage{"id_token_claims": verified.claims}}, nil
}

func (p *Microsoft) Exchange(ctx context.Context, request ExchangeRequest) (Identity, error) {
	token, identity, err := p.authenticate(ctx, request)
	if err != nil {
		return Identity{}, err
	}
	enrichmentCtx, cancel := context.WithTimeout(ctx, p.enrichmentTimeout)
	defer cancel()
	identity, unavailable := p.enrich(enrichmentCtx, token.AccessToken, identity)
	if len(unavailable) != 0 && ctx.Err() == nil {
		warnMicrosoftEnrichment(ctx, unavailable)
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, failure("exchange", err)
	}
	return identity, nil
}

func (p *Microsoft) authenticate(ctx context.Context, request ExchangeRequest) (*oauth2.Token, Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, p.client.Timeout)
	defer cancel()
	token, _, claims, err := p.exchange(ctx, request)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			err = errors.Join(err, contextErr)
		}
		return nil, Identity{}, err
	}
	fields, err := jsonObject(claims)
	if err != nil {
		return nil, Identity{}, failure("identity verification", err)
	}
	tenant, err := nonemptyString(fields["tid"])
	if err != nil || !microsoftTenantPattern.MatchString(tenant) {
		return nil, Identity{}, failure("identity verification", errors.New("valid Microsoft tenant is required"))
	}
	objectID, err := nonemptyString(fields["oid"])
	if err != nil {
		return nil, Identity{}, failure("identity verification", err)
	}
	var tokenProfile struct {
		Email *string `json:"email"`
		Name  *string `json:"name"`
	}
	if err := json.Unmarshal(claims, &tokenProfile); err != nil {
		return nil, Identity{}, failure("identity normalization", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, Identity{}, failure("identity verification", err)
	}
	return token, Identity{Provider: p.Name(), ID: "msft:" + objectID + "@" + tenant,
		Email: nilIfEmpty(tokenProfile.Email), Name: nilIfEmpty(tokenProfile.Name),
		Origin: map[string]json.RawMessage{"id_token_claims": claims}}, nil
}
