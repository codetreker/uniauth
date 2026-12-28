package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codetreker/uniauth/internal/apps"
	"github.com/codetreker/uniauth/internal/providers"
)

type nativeProvider struct {
	*testProvider
	verify func(context.Context, providers.NativeVerifyRequest) (providers.Identity, error)
	native providers.NativeClientConfig
}

func (p *nativeProvider) VerifyNative(ctx context.Context, req providers.NativeVerifyRequest) (providers.Identity, error) {
	return p.verify(ctx, req)
}

func (p *nativeProvider) NativeConfig() providers.NativeClientConfig {
	return p.native
}

func nativeRequest(body string, credential *apps.CreatedApp) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/auth/native", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if credential != nil {
		r.SetBasicAuth(credential.App.ID, credential.Secret)
	}
	return r
}

func nativeCall(f *fixture, r *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	f.mux.ServeHTTP(response, r)
	return response
}

func nativeIdentity(name string) providers.Identity {
	return providers.Identity{Provider: name, ID: name + ":subject", Origin: map[string]json.RawMessage{"id_token_claims": json.RawMessage(`{"unknown":false,"email":null}`)}}
}

func TestNativeAuthenticationAndIdentity(t *testing.T) {
	f := newFixture(t, nil)
	var count atomic.Int32
	f.h.providers["google"] = &nativeProvider{testProvider: f.google, verify: func(_ context.Context, req providers.NativeVerifyRequest) (providers.Identity, error) {
		count.Add(1)
		if req.IDToken != "token" || req.Nonce != "nonce" || req.AccessToken != "" {
			t.Errorf("unexpected native request: %#v", req)
		}
		return nativeIdentity("google"), nil
	}}
	valid := `{"provider":"google","id_token":"token","nonce":"nonce"}`
	checkIdentity := func(r *http.Request) {
		t.Helper()
		response := nativeCall(f, r)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" || response.Header().Get("X-Request-ID") == "" {
			t.Fatalf("native response: %d %v %s", response.Code, response.Header(), response.Body)
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || len(got) != 7 || string(got["email"]) != "null" || !bytes.Contains(got["origin"], []byte(`"unknown":false`)) {
			t.Fatalf("identity not preserved: %s (%v)", response.Body, err)
		}
	}
	checkIdentity(nativeRequest(valid, &f.app))
	assertCode(t, nativeCall(f, nativeRequest(fmt.Sprintf(`{"app_id":%q,"provider":"google","id_token":"token","nonce":"nonce"}`, f.app.App.ID), nil)), 401, "invalid_app")
	updateDiscoveryApp(t, f, func(input *apps.AppInput) {
		input.AuthMethods = []string{apps.AuthMethodSecret, apps.AuthMethodPublicNative}
	})
	checkIdentity(nativeRequest(fmt.Sprintf(`{"app_id":%q,"provider":"google","id_token":"token","nonce":"nonce"}`, f.app.App.ID), nil))
	assertCode(t, nativeCall(f, nativeRequest(fmt.Sprintf(`{"app_id":%q,"provider":"google","id_token":"token"}`, f.app.App.ID), &f.app)), 400, "invalid_request")
	assertCode(t, nativeCall(f, nativeRequest(valid, nil)), 400, "invalid_request")
	wrong := f.app
	wrong.Secret = "wrong"
	assertCode(t, nativeCall(f, nativeRequest(valid, &wrong)), 401, "invalid_app")
	r := nativeRequest(valid, &f.app)
	r.Header.Add("Authorization", r.Header.Get("Authorization"))
	response := nativeCall(f, r)
	assertCode(t, response, 401, "invalid_app")
	if response.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing Basic challenge")
	}
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.AuthMethods = []string{apps.AuthMethodPublicNative} })
	assertCode(t, nativeCall(f, nativeRequest(valid, &f.app)), 401, "invalid_app")
	updateDiscoveryApp(t, f, func(input *apps.AppInput) {
		input.Enabled = false
		input.AuthMethods = []string{apps.AuthMethodPublicNative}
	})
	assertCode(t, nativeCall(f, nativeRequest(fmt.Sprintf(`{"app_id":%q,"provider":"google","id_token":"token"}`, f.app.App.ID), nil)), 401, "invalid_app")
	assertCode(t, nativeCall(f, nativeRequest(`{"app_id":"unknown","provider":"google","id_token":"token"}`, nil)), 401, "invalid_app")
	assertCode(t, nativeCall(f, nativeRequest(`{"app_id":"","provider":"google","id_token":"token"}`, nil)), 400, "invalid_request")
	assertCode(t, nativeCall(f, nativeRequest(fmt.Sprintf(`{"app_id":%q,"provider":"google","id_token":"token"}`, strings.Repeat("a", 129)), nil)), 400, "invalid_request")
	if count.Load() != 2 {
		t.Fatalf("invalid authentication reached provider: %d", count.Load())
	}
}

func TestNativeStrictRequest(t *testing.T) {
	f := newFixture(t, nil)
	var count atomic.Int32
	f.h.providers["google"] = &nativeProvider{testProvider: f.google, verify: func(_ context.Context, _ providers.NativeVerifyRequest) (providers.Identity, error) {
		count.Add(1)
		return nativeIdentity("google"), nil
	}}
	for name, body := range map[string]string{
		"missing": `{}`, "null": `null`, "array": `[]`, "null token": `{"provider":"google","id_token":null}`,
		"empty token": `{"provider":"google","id_token":""}`, "empty nonce": `{"provider":"google","id_token":"x","nonce":""}`,
		"empty access": `{"provider":"microsoft","id_token":"x","access_token":""}`, "duplicate": `{"provider":"google","id_token":"x","id\u005ftoken":"y"}`,
		"unknown": `{"provider":"google","id_token":"x","extra":"x"}`, "trailing": `{"provider":"google","id_token":"x"} {}`,
		"invalid utf8": "{\"provider\":\"google\",\"id_token\":\"\xff\"}", "large token": `{"provider":"google","id_token":"` + strings.Repeat("a", 8193) + `"}`,
		"large nonce":   `{"provider":"google","id_token":"x","nonce":"` + strings.Repeat("a", 513) + `"}`,
		"large access":  `{"provider":"microsoft","id_token":"x","access_token":"` + strings.Repeat("a", 4097) + `"}`,
		"large body":    `{"provider":"google","id_token":"x"}` + strings.Repeat(" ", 16<<10),
		"google access": `{"provider":"google","id_token":"x","access_token":"a"}`, "github": `{"provider":"github","id_token":"x"}`,
		"unknown provider": `{"provider":"other","id_token":"x"}`, "unconfigured": `{"provider":"microsoft","id_token":"x"}`,
	} {
		t.Run(name, func(t *testing.T) { assertCode(t, nativeCall(f, nativeRequest(body, &f.app)), 400, "invalid_request") })
	}
	for _, contentType := range []string{"", "text/plain", "application/json;broken"} {
		r := nativeRequest(`{"provider":"google","id_token":"x"}`, &f.app)
		r.Header.Set("Content-Type", contentType)
		assertCode(t, nativeCall(f, r), 400, "invalid_request")
	}
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.Providers = []string{"github"} })
	assertCode(t, nativeCall(f, nativeRequest(`{"provider":"google","id_token":"x"}`, &f.app)), 400, "invalid_request")
	if count.Load() != 0 {
		t.Fatal("invalid request reached provider")
	}
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.Providers = []string{"google"} })
	f.h.providers["google"] = f.google
	assertCode(t, nativeCall(f, nativeRequest(`{"provider":"google","id_token":"x"}`, &f.app)), 400, "invalid_request")
}

func TestNativeFieldBoundaries(t *testing.T) {
	f := newFixture(t, nil)
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.Providers = []string{"microsoft"} })
	f.h.providers["microsoft"] = &nativeProvider{testProvider: &testProvider{name: "microsoft"}, verify: func(_ context.Context, req providers.NativeVerifyRequest) (providers.Identity, error) {
		if len(req.IDToken) != 8192 || len(req.Nonce) != 512 || len(req.AccessToken) != 4096 {
			t.Errorf("field boundaries changed: %d %d %d", len(req.IDToken), len(req.Nonce), len(req.AccessToken))
		}
		return nativeIdentity("microsoft"), nil
	}}
	body := fmt.Sprintf(`{"provider":"microsoft","id_token":%q,"nonce":%q,"access_token":%q}`, strings.Repeat("i", 8192), strings.Repeat("n", 512), strings.Repeat("a", 4096))
	body += strings.Repeat(" ", (16<<10)-len(body))
	if response := nativeCall(f, nativeRequest(body, &f.app)); response.Code != http.StatusOK {
		t.Fatalf("boundary request: %d %s", response.Code, response.Body)
	}
}

func TestNativeProviderFailuresAndPrivacy(t *testing.T) {
	var logs bytes.Buffer
	f := newFixture(t, func(config *Config) { config.Logger = slog.New(slog.NewJSONHandler(&logs, nil)) })
	fake := &nativeProvider{testProvider: f.google}
	f.h.providers["google"] = fake
	body := `{"provider":"google","id_token":"PRIVATE_TOKEN","nonce":"PRIVATE_NONCE"}`
	for _, tc := range []struct {
		name     string
		identity providers.Identity
		err      error
		status   int
		code     string
	}{
		{"invalid token", providers.Identity{}, fmt.Errorf("PRIVATE_TOKEN: %w", providers.ErrInvalidToken), 401, "invalid_token"},
		{"upstream failure", providers.Identity{}, errors.New("PRIVATE_TOKEN PRIVATE_NONCE"), 502, "provider_failed"},
		{"wrong provider", nativeIdentity("microsoft"), nil, 502, "provider_failed"},
		{"missing ID", providers.Identity{Provider: "google", Origin: map[string]json.RawMessage{}}, nil, 502, "provider_failed"},
		{"missing origin", providers.Identity{Provider: "google", ID: "PRIVATE_ID"}, nil, 502, "provider_failed"},
		{"invalid JSON origin", providers.Identity{Provider: "google", ID: "PRIVATE_ID", Origin: map[string]json.RawMessage{"x": json.RawMessage(`{`)}}, nil, 502, "provider_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake.verify = func(context.Context, providers.NativeVerifyRequest) (providers.Identity, error) {
				return tc.identity, tc.err
			}
			assertCode(t, nativeCall(f, nativeRequest(body, &f.app)), tc.status, tc.code)
		})
	}
	if strings.Contains(logs.String(), "PRIVATE_") || !strings.Contains(logs.String(), `"phase":"native_verify"`) || !strings.Contains(logs.String(), `"operation_id":`) {
		t.Fatalf("unsafe or incomplete logs: %s", &logs)
	}
}

func TestNativeMicrosoftAndCancellation(t *testing.T) {
	f := newFixture(t, func(config *Config) { config.CallbackTimeout = 25 * time.Millisecond })
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.Providers = []string{"microsoft"} })
	microsoft := &nativeProvider{testProvider: &testProvider{name: "microsoft"}}
	f.h.providers["microsoft"] = microsoft
	body := `{"provider":"microsoft","id_token":"token","nonce":"nonce","access_token":"access"}`
	microsoft.verify = func(_ context.Context, req providers.NativeVerifyRequest) (providers.Identity, error) {
		if req.IDToken != "token" || req.Nonce != "nonce" || req.AccessToken != "access" {
			t.Errorf("request not forwarded: %#v", req)
		}
		return nativeIdentity("microsoft"), nil
	}
	if response := nativeCall(f, nativeRequest(body, &f.app)); response.Code != 200 {
		t.Fatalf("Microsoft = %d %s", response.Code, response.Body)
	}
	microsoft.verify = func(ctx context.Context, _ providers.NativeVerifyRequest) (providers.Identity, error) {
		<-ctx.Done()
		return providers.Identity{}, ctx.Err()
	}
	assertCode(t, nativeCall(f, nativeRequest(body, &f.app)), 502, "provider_failed")
	entered := make(chan struct{})
	microsoft.verify = func(ctx context.Context, _ providers.NativeVerifyRequest) (providers.Identity, error) {
		close(entered)
		<-ctx.Done()
		return providers.Identity{}, ctx.Err()
	}
	responses := make(chan *httptest.ResponseRecorder, 1)
	go func() { responses <- nativeCall(f, nativeRequest(body, &f.app)) }()
	<-entered
	if err := f.h.Close(); err != nil {
		t.Fatal(err)
	}
	assertCode(t, <-responses, 503, "service_unavailable")
	assertCode(t, nativeCall(f, nativeRequest(body, &f.app)), 503, "service_unavailable")
}

func TestNativeConcurrentCalls(t *testing.T) {
	f := newFixture(t, nil)
	var calls atomic.Int32
	f.h.providers["google"] = &nativeProvider{testProvider: f.google, verify: func(context.Context, providers.NativeVerifyRequest) (providers.Identity, error) {
		calls.Add(1)
		return nativeIdentity("google"), nil
	}}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			response := nativeCall(f, nativeRequest(`{"provider":"google","id_token":"token"}`, &f.app))
			if response.Code != 200 {
				t.Errorf("concurrent response: %d %s", response.Code, response.Body)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 12 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestNativeStoreAndRequestFailures(t *testing.T) {
	for _, public := range []bool{false, true} {
		t.Run(fmt.Sprintf("public=%t", public), func(t *testing.T) {
			f := newFixture(t, nil)
			body := `{"provider":"google","id_token":"token"}`
			var credentials *apps.CreatedApp
			if public {
				body = fmt.Sprintf(`{"app_id":%q,"provider":"google","id_token":"token"}`, f.app.App.ID)
			} else {
				credentials = &f.app
			}
			if err := f.store.Close(); err != nil {
				t.Fatal(err)
			}
			assertCode(t, nativeCall(f, nativeRequest(body, credentials)), http.StatusInternalServerError, "internal_error")
		})
	}
	for _, closeService := range []bool{false, true} {
		t.Run(fmt.Sprintf("closeService=%t", closeService), func(t *testing.T) {
			f := newFixture(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reader := &discoveryReadHook{Reader: strings.NewReader(`{"provider":"google","id_token":"token"}`)}
			status, code := http.StatusInternalServerError, "internal_error"
			if closeService {
				reader.hook = func() {
					if err := f.h.Close(); err != nil {
						t.Error(err)
					}
				}
				status, code = http.StatusServiceUnavailable, "service_unavailable"
			} else {
				reader.hook = cancel
			}
			r := httptest.NewRequest(http.MethodPost, "/auth/native", reader).WithContext(ctx)
			r.Header.Set("Content-Type", "application/json")
			r.SetBasicAuth(f.app.App.ID, f.app.Secret)
			assertCode(t, nativeCall(f, r), status, code)
		})
	}
}

func TestNativeShutdownPrecedesAppFailure(t *testing.T) {
	f := newFixture(t, nil)
	r := nativeRequest(`{}`, &f.app)
	response := httptest.NewRecorder()
	r, ok := f.h.begin(response, r)
	if !ok {
		t.Fatal("handler closed before request began")
	}
	if err := f.h.Close(); err != nil {
		t.Fatal(err)
	}
	if !f.h.nativeAppError(response, r, errors.New("app lookup canceled")) {
		t.Fatal("shutdown did not stop authentication")
	}
	assertCode(t, response, http.StatusServiceUnavailable, "service_unavailable")
}

func TestNativeBodyReadFailureIsClassifiedAndSanitized(t *testing.T) {
	var logs bytes.Buffer
	f := newFixture(t, func(config *Config) { config.Logger = slog.New(slog.NewJSONHandler(&logs, nil)) })
	cause := &net.DNSError{Err: "PRIVATE_BODY_ERROR", IsTimeout: true}
	reader := &discoveryReadHook{err: cause}
	r := httptest.NewRequest(http.MethodPost, "/auth/native", reader)
	r.Header.Set("Content-Type", "application/json")
	r.SetBasicAuth(f.app.App.ID, f.app.Secret)
	assertCode(t, nativeCall(f, r), http.StatusBadRequest, "invalid_request")
	if strings.Contains(logs.String(), "PRIVATE_BODY_ERROR") || !strings.Contains(logs.String(), `"error_cause":"network_timeout"`) {
		t.Fatalf("body error not safely classified: %s", &logs)
	}
}
