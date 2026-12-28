package providers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func nativeFixture(t *testing.T, name string) (*fixture, NativeVerifier) {
	t.Helper()
	f := newFixture(t)
	config := f.config()
	config.NativeClientIDs = []string{"native-client"}
	if name == "google" {
		p, err := newGoogle(context.Background(), config, f.issuer)
		if err != nil {
			t.Fatal(err)
		}
		return f, p
	}
	f.claims["iss"] = microsoftIssuerPrefix + microsoftTenant + "/v2.0"
	p, err := newMicrosoft(context.Background(), config, f.server.URL+"/jwks", oauth2.Endpoint{}, f.server.URL+"/profile", f.server.URL+"/photo")
	if err != nil {
		t.Fatal(err)
	}
	return f, p
}

func TestNativeConfigSingleSourceOfTruth(t *testing.T) {
	t.Run("google web and ios", func(t *testing.T) {
		f := newFixture(t)
		config := f.config()
		p, err := newGoogle(context.Background(), config, f.issuer)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.NativeConfig(); got != (NativeClientConfig{WebClientID: "client-id"}) {
			t.Fatalf("google native config without iOS = %#v", got)
		}
		config.IOSClientID = "google-ios-client"
		p, err = newGoogle(context.Background(), config, f.issuer)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.NativeConfig(); got != (NativeClientConfig{WebClientID: "client-id", IOSClientID: "google-ios-client"}) {
			t.Fatalf("google native config with iOS = %#v", got)
		}
		f.claims["aud"] = "google-ios-client"
		if _, err := p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce"}); err != nil {
			t.Fatalf("google iOS client ID was not accepted for native verification: %v", err)
		}
	})

	t.Run("microsoft primary and override", func(t *testing.T) {
		f := newFixture(t)
		f.claims["iss"] = microsoftIssuerPrefix + microsoftTenant + "/v2.0"
		config := f.config()
		p, err := newMicrosoft(context.Background(), config, f.server.URL+"/jwks", oauth2.Endpoint{}, f.server.URL+"/profile", f.server.URL+"/photo")
		if err != nil {
			t.Fatal(err)
		}
		if got := p.NativeConfig(); got != (NativeClientConfig{ClientID: "client-id"}) {
			t.Fatalf("microsoft default native config = %#v", got)
		}
		config.NativeClientID = "msft-native-client"
		p, err = newMicrosoft(context.Background(), config, f.server.URL+"/jwks", oauth2.Endpoint{}, f.server.URL+"/profile", f.server.URL+"/photo")
		if err != nil {
			t.Fatal(err)
		}
		if got := p.NativeConfig(); got != (NativeClientConfig{ClientID: "msft-native-client"}) {
			t.Fatalf("microsoft override native config = %#v", got)
		}
		f.claims["aud"] = "msft-native-client"
		if _, err := p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce"}); err != nil {
			t.Fatalf("microsoft native client ID override was not accepted for verification: %v", err)
		}
	})

	t.Run("validation rejects whitespace and mismatched provider fields", func(t *testing.T) {
		f := newFixture(t)
		paddedIOS := f.config()
		paddedIOS.IOSClientID = " ios"
		if _, err := newGoogle(context.Background(), paddedIOS, f.issuer); err == nil {
			t.Fatal("padded iOS client ID accepted")
		}
		wrongGoogle := f.config()
		wrongGoogle.NativeClientID = "msft-only"
		if _, err := newGoogle(context.Background(), wrongGoogle, f.issuer); err == nil {
			t.Fatal("Microsoft native override accepted on Google")
		}
		wrongMicrosoft := f.config()
		wrongMicrosoft.IOSClientID = "google-only"
		if _, err := newMicrosoft(context.Background(), wrongMicrosoft, f.server.URL+"/jwks", oauth2.Endpoint{}, f.server.URL+"/profile", f.server.URL+"/photo"); err == nil {
			t.Fatal("Google iOS client ID accepted on Microsoft")
		}
		wrongGitHub := f.config()
		wrongGitHub.IOSClientID = "google-only"
		if _, err := NewGitHub(wrongGitHub); err == nil {
			t.Fatal("iOS client ID accepted on GitHub")
		}
	})
}

func nativeToken(t *testing.T, f *fixture) string {
	t.Helper()
	return testMicrosoftToken(t, f.key, "fixture", f.claims)
}

func TestNativeVerificationClaims(t *testing.T) {
	for _, provider := range []string{"google", "microsoft"} {
		for _, tc := range []struct {
			name   string
			change func(*fixture)
			nonce  string
			valid  bool
		}{
			{"primary audience", nil, "expected-nonce", true},
			{"native audience", func(f *fixture) { f.claims["aud"] = "native-client" }, "expected-nonce", true},
			{"unknown audience", func(f *fixture) { f.claims["aud"] = "other" }, "expected-nonce", false},
			{"multiple audiences authorized", func(f *fixture) { f.claims["aud"] = []string{"other", "native-client"}; f.claims["azp"] = "client-id" }, "expected-nonce", true},
			{"multiple audiences no authorized party", func(f *fixture) { f.claims["aud"] = []string{"other", "client-id"} }, "expected-nonce", false},
			{"wrong authorized party", func(f *fixture) { f.claims["azp"] = "other" }, "expected-nonce", false},
			{"bad authorized party type", func(f *fixture) { f.claims["azp"] = 42 }, "expected-nonce", false},
			{"nonce mismatch", nil, "other", false},
			{"missing request nonce", nil, "", false},
			{"empty nonce", func(f *fixture) { delete(f.claims, "nonce") }, "", true},
			{"expired", func(f *fixture) { f.claims["exp"] = time.Now().Add(-time.Minute).Unix() }, "expected-nonce", false},
			{"missing issued at", func(f *fixture) { delete(f.claims, "iat") }, "expected-nonce", false},
			{"future issued at", func(f *fixture) { f.claims["iat"] = time.Now().Add(2 * time.Minute).Unix() }, "expected-nonce", false},
			{"expiry before issued at", func(f *fixture) { f.claims["iat"] = time.Now().Unix(); f.claims["exp"] = time.Now().Unix() }, "expected-nonce", false},
			{"wrong issuer", func(f *fixture) { f.claims["iss"] = "https://invalid.example" }, "expected-nonce", false},
			{"missing subject", func(f *fixture) { delete(f.claims, "sub") }, "expected-nonce", false},
			{"invalid email", func(f *fixture) { f.claims["email"] = 123 }, "expected-nonce", false},
		} {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				f, verifier := nativeFixture(t, provider)
				if tc.change != nil {
					tc.change(f)
				}
				identity, err := verifier.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: tc.nonce})
				if tc.valid {
					if err != nil {
						t.Fatal(err)
					}
					if identity.Provider != provider || identity.ID == "" || !strings.Contains(string(identity.Origin["id_token_claims"]), `"unknown":{"value":false}`) {
						t.Fatalf("identity=%+v", identity)
					}
				} else if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("expected invalid token: %v", err)
				}
			})
		}
	}
}

func TestNativeProviderSpecificValidation(t *testing.T) {
	for _, tc := range []struct {
		name, provider string
		change         func(*fixture)
		request        NativeVerifyRequest
	}{
		{"google access token", "google", nil, NativeVerifyRequest{AccessToken: "access-secret"}},
		{"google email verified type", "google", func(f *fixture) { f.claims["email_verified"] = "true" }, NativeVerifyRequest{}},
		{"google picture type", "google", func(f *fixture) { f.claims["picture"] = 1 }, NativeVerifyRequest{}},
		{"microsoft tenant", "microsoft", func(f *fixture) { f.claims["tid"] = testOrgOne; f.claims["iss"] = testMicrosoftIssuer(testOrgOne) }, NativeVerifyRequest{}},
		{"microsoft object", "microsoft", func(f *fixture) { delete(f.claims, "oid") }, NativeVerifyRequest{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := nativeFixture(t, tc.provider)
			if tc.change != nil {
				tc.change(f)
			}
			tc.request.IDToken, tc.request.Nonce = nativeToken(t, f), "expected-nonce"
			_, err := p.VerifyNative(context.Background(), tc.request)
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("expected invalid token: %v", err)
			}
		})
	}
}

func TestNativeMicrosoftEnrichmentAndAccessTokenHash(t *testing.T) {
	for _, tc := range []struct {
		name, access, hash string
		failure, valid     bool
	}{
		{"no access", "", "", false, true},
		{"enriched", "access-secret", "correct", false, true},
		{"optional graph failure", "access-secret", "correct", true, true},
		{"hash mismatch", "wrong", "correct", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := nativeFixture(t, "microsoft")
			if tc.hash != "" {
				sum := sha256.Sum256([]byte("access-secret"))
				f.claims["at_hash"] = base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
			}
			if tc.failure {
				f.status["/profile"] = http.StatusServiceUnavailable
				f.status["/photo"] = http.StatusServiceUnavailable
			}
			identity, err := p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce", AccessToken: tc.access})
			if !tc.valid {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("expected invalid token: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, profile := identity.Origin["profile"]
			if profile != (tc.access != "" && !tc.failure) {
				t.Fatalf("unexpected origin: %s", identity.Origin)
			}
			if tc.access == "" {
				for _, path := range f.requests {
					if path == "/profile" || path == "/photo" {
						t.Fatalf("unexpected graph request: %v", f.requests)
					}
				}
			}
		})
	}
}

func TestNativeJWKSFailureAndBadSignature(t *testing.T) {
	for _, name := range []string{"google", "microsoft"} {
		t.Run(name+"/upstream failure", func(t *testing.T) {
			f, p := nativeFixture(t, name)
			f.status["/jwks"] = http.StatusServiceUnavailable
			_, err := p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce"})
			var status statusError
			if err == nil || errors.Is(err, ErrInvalidToken) || !errors.As(err, &status) {
				t.Fatalf("upstream failure misclassified: %v", err)
			}
		})
		t.Run(name+"/signature", func(t *testing.T) {
			f, p := nativeFixture(t, name)
			token := nativeToken(t, f)
			parts := strings.Split(token, ".")
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			signature[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(signature)
			_, err = p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: strings.Join(parts, "."), Nonce: "expected-nonce"})
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("signature failure misclassified: %v", err)
			}
		})
	}
}

func TestNativeGoogleClaimsPreserveValues(t *testing.T) {
	f, p := nativeFixture(t, "google")
	f.claims["email"] = "one@example.test"
	f.claims["email_verified"] = false
	f.claims["picture"] = "https://example.test/a"
	identity, err := p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce"})
	if err != nil {
		t.Fatal(err)
	}
	if identity.ID != "google:user-123" || identity.Email == nil || *identity.Email != "one@example.test" || identity.EmailVerified == nil || *identity.EmailVerified || identity.AvatarURL == nil {
		t.Fatalf("identity=%+v", identity)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(identity.Origin["id_token_claims"], &claims); err != nil || string(claims["optional"]) != "null" {
		t.Fatalf("claims=%s err=%v", identity.Origin["id_token_claims"], err)
	}
}

func TestNativeGoogleIssuers(t *testing.T) {
	for _, tc := range []struct {
		issuer string
		valid  bool
	}{
		{"https://accounts.google.com", true}, {"accounts.google.com", true}, {"https://accounts.google.com/", false},
	} {
		t.Run(tc.issuer, func(t *testing.T) {
			f, verifier := nativeFixture(t, "google")
			verifier.(*Google).native.issuer = "https://accounts.google.com"
			f.claims["iss"] = tc.issuer
			_, err := verifier.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce"})
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("expected invalid issuer: %v", err)
			}
		})
	}
}

func TestNativeGoogleKeyRotationAndFailedRefresh(t *testing.T) {
	f, verifier := nativeFixture(t, "google")
	first := nativeToken(t, f)
	request := NativeVerifyRequest{IDToken: first, Nonce: "expected-nonce"}
	if _, err := verifier.VerifyNative(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.key = other
	request.IDToken = nativeToken(t, f)
	f.status["/jwks"] = http.StatusServiceUnavailable
	if _, err := verifier.VerifyNative(context.Background(), request); err == nil || errors.Is(err, ErrInvalidToken) {
		t.Fatalf("fetch failure: %v", err)
	}
	request.IDToken = first
	if _, err := verifier.VerifyNative(context.Background(), request); err != nil {
		t.Fatalf("cached key lost: %v", err)
	}
	delete(f.status, "/jwks")
	request.IDToken = nativeToken(t, f)
	if _, err := verifier.VerifyNative(context.Background(), request); err != nil {
		t.Fatalf("rotation failed: %v", err)
	}
}

func TestNativeGoogleConcurrentKeyRefresh(t *testing.T) {
	key := signingKey(t)
	fixture := &microsoftTestJWKS{started: make(chan struct{}, 1), release: make(chan struct{})}
	fixture.set(t, testMicrosoftJWK(t, key, "key", ""))
	server := httptest.NewServer(fixture)
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	set := &googleKeySet{client: boundedClient(client), url: server.URL + "/jwks"}
	claims := testMicrosoftClaims(microsoftTenant)
	token := testMicrosoftToken(t, key, "key", claims)
	leader := make(chan error, 1)
	go func() { _, err := set.VerifySignature(context.Background(), token); leader <- err }()
	select {
	case <-fixture.started:
	case <-time.After(time.Second):
		t.Fatal("refresh did not start")
	}
	base, cancel := context.WithCancel(context.Background())
	waiting := &microsoftWaitingContext{Context: base, waiting: make(chan struct{})}
	waiter := make(chan error, 1)
	go func() { _, err := set.VerifySignature(waiting, token); waiter <- err }()
	select {
	case <-waiting.waiting:
	case <-time.After(time.Second):
		close(fixture.release)
		t.Fatal("waiter did not join refresh")
	}
	cancel()
	select {
	case err := <-waiter:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter cancellation: %v", err)
		}
	case <-time.After(time.Second):
		close(fixture.release)
		t.Fatal("waiter did not cancel")
	}
	close(fixture.release)
	select {
	case err := <-leader:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("leader did not finish")
	}
	if fixture.requests() != 1 {
		t.Fatalf("unexpected fetch count: %d", fixture.requests())
	}
}

func TestNativeDiagnosticsReportInvalidProviderClaims(t *testing.T) {
	for _, name := range []string{"google", "microsoft"} {
		t.Run(name, func(t *testing.T) {
			f, p := nativeFixture(t, name)
			f.claims["email"] = 42
			var logs bytes.Buffer
			ctx := WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
			_, err := p.VerifyNative(ctx, NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: "expected-nonce"})
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("expected invalid token: %v", err)
			}
			record := diagnosticRecord(t, diagnosticRecords(t, &logs), "native_verify", "completed")
			if record["outcome"] != "failed" {
				t.Fatalf("unexpected diagnostic: %v", record)
			}
		})
	}
}

func TestNativeGoogleJWKSFailures(t *testing.T) {
	for _, body := range []string{`{`, `{"keys":[{"kty":"RSA","n":4}]}`, `{"keys":[]}`} {
		t.Run(body, func(t *testing.T) {
			fixture := &microsoftTestJWKS{body: body}
			server := httptest.NewServer(fixture)
			defer server.Close()
			client := server.Client()
			client.Timeout = time.Second
			set := &googleKeySet{client: boundedClient(client), url: server.URL + "/jwks"}
			_, err := set.VerifySignature(context.Background(), testMicrosoftToken(t, signingKey(t), "key", testMicrosoftClaims(microsoftTenant)))
			var fetchErr *keyFetchError
			if !errors.As(err, &fetchErr) {
				t.Fatalf("expected JWKS error: %v", err)
			}
		})
	}
	cause := errors.New("key server unavailable")
	client := &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })}
	set := &googleKeySet{client: boundedClient(client), url: "https://example.test/jwks"}
	_, err := set.VerifySignature(context.Background(), testMicrosoftToken(t, signingKey(t), "key", testMicrosoftClaims(microsoftTenant)))
	if !errors.Is(err, cause) {
		t.Fatalf("transport cause lost: %v", err)
	}
	if _, err := set.VerifySignature(context.Background(), "invalid"); err == nil {
		t.Fatal("invalid signature envelope accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := set.VerifySignature(ctx, testMicrosoftToken(t, signingKey(t), "key", testMicrosoftClaims(microsoftTenant))); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}

func TestNativeRejectsNullStringClaims(t *testing.T) {
	for _, name := range []string{"nonce", "at_hash"} {
		t.Run(name, func(t *testing.T) {
			f, p := nativeFixture(t, "google")
			f.claims[name] = nil
			nonce := "expected-nonce"
			if name == "nonce" {
				nonce = ""
			}
			_, err := p.VerifyNative(context.Background(), NativeVerifyRequest{IDToken: nativeToken(t, f), Nonce: nonce})
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("null %s accepted: %v", name, err)
			}
		})
	}
}
