package sdkintegration

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/codetreker/uniauth/internal/apps"
	uniauth "github.com/codetreker/uniauth/sdk/go"
)

func TestGoNativeAndPublicPKCEAgainstGateway(t *testing.T) {
	g := newGateway(t)
	input := discoveryInput(g)
	input.AuthMethods = []string{apps.AuthMethodSecret, apps.AuthMethodPKCE, apps.AuthMethodPublicNative}
	input.RedirectURIs = []string{"com.example.app:/oauth2redirect", "myapp://auth/callback", "http://127.0.0.1/callback?existing=preserved"}
	updateDiscoveryApp(t, g, input)
	public, err := uniauth.New(uniauth.Config{BaseURL: g.server.URL, AppID: g.app.App.ID, Public: true, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	confidential := g.client(t, g.app)
	for _, callback := range []string{input.RedirectURIs[0], input.RedirectURIs[1], "http://127.0.0.1:49152/callback?existing=preserved"} {
		t.Run(callback, func(t *testing.T) {
			for _, client := range []*uniauth.Client{public, confidential} {
				available, err := client.Providers(t.Context(), callback)
				if err != nil || !slices.Equal(available, []uniauth.Provider{uniauth.Google}) {
					t.Fatalf("discovery: %v %v", available, err)
				}
				discovery, err := client.Discover(t.Context(), callback)
				if err != nil || !slices.Equal(discovery.Providers, []uniauth.Provider{uniauth.Google}) ||
					discovery.Native.Microsoft != nil || discovery.Native.Google == nil ||
					discovery.Native.Google.WebClientID != "google-web-client" || discovery.Native.Google.IOSClientID != "google-ios-client" {
					t.Fatalf("native discovery: %#v %v", discovery, err)
				}
			}
			verifier, err := uniauth.GenerateCodeVerifier()
			if err != nil {
				t.Fatal(err)
			}
			request := uniauth.AuthorizationRequest{Provider: uniauth.Google, RedirectURI: callback, State: uniauth.GenerateState(), CodeChallenge: uniauth.CodeChallengeS256(verifier), CodeChallengeMethod: "S256"}
			code := g.loginRequest(t, public, request, "")
			_, err = public.ResultWithPKCE(t.Context(), code, strings.Repeat("x", 43))
			assertAPIError(t, err, http.StatusGone, "result_unavailable")
			identity, err := public.ResultWithPKCE(t.Context(), code, verifier)
			if err != nil {
				t.Fatal(err)
			}
			assertIdentity(t, identity)
			_, err = public.ResultWithPKCE(t.Context(), code, verifier)
			assertAPIError(t, err, http.StatusGone, "result_unavailable")
			code = g.loginRequest(t, confidential, request, "")
			identity, err = confidential.ResultWithPKCE(t.Context(), code, verifier)
			if err != nil {
				t.Fatal(err)
			}
			assertIdentity(t, identity)
		})
	}
	for _, client := range []*uniauth.Client{public, confidential} {
		identity, err := client.VerifyNative(t.Context(), uniauth.NativeVerifyRequest{Provider: uniauth.Google, IDToken: "native-token", Nonce: "native-nonce"})
		if err != nil {
			t.Fatal(err)
		}
		assertIdentity(t, identity)
		_, err = client.VerifyNative(t.Context(), uniauth.NativeVerifyRequest{Provider: uniauth.Google, IDToken: "invalid"})
		assertAPIError(t, err, http.StatusUnauthorized, "invalid_token")
	}

	// PKCE-only public client receives empty native config.
	input.AuthMethods = []string{apps.AuthMethodPKCE}
	updateDiscoveryApp(t, g, input)
	discovery, err := public.Discover(t.Context(), input.RedirectURIs[0])
	if err != nil || !slices.Equal(discovery.Providers, []uniauth.Provider{uniauth.Google}) || discovery.Native.Google != nil || discovery.Native.Microsoft != nil {
		t.Fatalf("pkce-only public discovery leaked native config: %#v %v", discovery, err)
	}

	// Native-only public client without callbacks discovers native config with empty redirect URI.
	input.AuthMethods = []string{apps.AuthMethodPublicNative}
	input.RedirectURIs = []string{}
	updateDiscoveryApp(t, g, input)
	discovery, err = public.Discover(t.Context(), "")
	if err != nil || !slices.Equal(discovery.Providers, []uniauth.Provider{uniauth.Google}) ||
		discovery.Native.Google == nil || discovery.Native.Google.WebClientID != "google-web-client" || discovery.Native.Google.IOSClientID != "google-ios-client" {
		t.Fatalf("native-only public discovery: %#v %v", discovery, err)
	}
}
