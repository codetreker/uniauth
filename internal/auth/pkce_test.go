package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/codetreker/uniauth/internal/apps"
)

const testVerifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"

func challengeFor(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func startPKCE(t *testing.T, f *fixture, redirectURI, challenge string) (string, *http.Cookie) {
	t.Helper()
	query := url.Values{"app_id": {f.app.App.ID}, "provider": {"google"}, "redirect_uri": {redirectURI}, "state": {"client-state"}}
	if challenge != "" {
		query.Set("code_challenge", challenge)
		query.Set("code_challenge_method", "S256")
	}
	response := f.call("GET", "/auth/authorize?"+query.Encode(), nil, nil, nil)
	if response.Code != http.StatusFound {
		t.Fatalf("authorize = %d: %s", response.Code, response.Body)
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return location.Query().Get("state"), response.Result().Cookies()[0]
}

func completePKCE(t *testing.T, f *fixture, state string, cookie *http.Cookie, redirectURI string) string {
	t.Helper()
	response := f.call("GET", "/auth/callback/google?"+url.Values{"state": {state}, "code": {"provider-code"}}.Encode(), nil, []*http.Cookie{cookie}, nil)
	if response.Code != http.StatusFound {
		t.Fatalf("callback = %d: %s", response.Code, response.Body)
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := url.Parse(redirectURI)
	if err != nil {
		t.Fatal(err)
	}
	if location.Scheme != want.Scheme || location.Host != want.Host || location.Path != want.Path || location.Query().Get("state") != "client-state" || location.Query().Get("code") == "" {
		t.Fatalf("callback redirect = %s", location)
	}
	return location.Query().Get("code")
}

func publicResult(f *fixture, appID, code, verifier string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"app_id": appID, "code": code, "code_verifier": verifier})
	return f.call("POST", "/auth/result", bytes.NewReader(body), nil, nil)
}

func TestPublicPKCECallbacksAndAtomicRetrieval(t *testing.T) {
	for _, callback := range []struct{ registered, actual string }{
		{"http://127.0.0.1/callback?flow=one", "http://127.0.0.1:32123/callback?flow=one"},
		{"com.example.app:/oauth2redirect", "com.example.app:/oauth2redirect"},
	} {
		t.Run(callback.registered, func(t *testing.T) {
			f := newFixture(t, nil)
			updateDiscoveryApp(t, f, func(input *apps.AppInput) {
				input.AuthMethods = []string{apps.AuthMethodPKCE}
				input.RedirectURIs = []string{callback.registered}
			})
			state, cookie := startPKCE(t, f, callback.actual, challengeFor(testVerifier))
			code := completePKCE(t, f, state, cookie, callback.actual)
			assertCode(t, publicResult(f, f.app.App.ID, code, strings.Repeat("z", 43)), 410, "result_unavailable")
			assertCode(t, publicResult(f, f.other.App.ID, code, testVerifier), 401, "invalid_app")
			assertCode(t, f.retrieve(code, &f.app), 401, "invalid_app")
			if result := publicResult(f, f.app.App.ID, code, testVerifier); result.Code != 200 {
				t.Fatalf("valid retrieval = %d %s", result.Code, result.Body)
			}
			assertCode(t, publicResult(f, f.app.App.ID, code, testVerifier), 410, "result_unavailable")
		})
	}
}

func TestPKCERequirementsAndLiveEligibility(t *testing.T) {
	f := newFixture(t, nil)
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.AuthMethods = []string{apps.AuthMethodPKCE} })
	query := url.Values{"app_id": {f.app.App.ID}, "provider": {"google"}, "redirect_uri": {f.app.App.RedirectURIs[0]}, "state": {"client-state"}}
	for name, values := range map[string]url.Values{
		"missing": {}, "challenge only": {"code_challenge": {challengeFor(testVerifier)}},
		"method only": {"code_challenge_method": {"S256"}}, "bad method": {"code_challenge": {challengeFor(testVerifier)}, "code_challenge_method": {"plain"}},
		"short": {"code_challenge": {"short"}, "code_challenge_method": {"S256"}}, "invalid chars": {"code_challenge": {strings.Repeat("a", 42) + "."}, "code_challenge_method": {"S256"}},
		"duplicate": {"code_challenge": {challengeFor(testVerifier), challengeFor(testVerifier)}, "code_challenge_method": {"S256"}},
	} {
		t.Run(name, func(t *testing.T) {
			q := url.Values{}
			for k, v := range query {
				q[k] = v
			}
			for k, v := range values {
				q[k] = v
			}
			assertCode(t, f.call("GET", "/auth/authorize?"+q.Encode(), nil, nil, nil), 400, "invalid_request")
		})
	}
	state, cookie := startPKCE(t, f, f.app.App.RedirectURIs[0], challengeFor(testVerifier))
	updateDiscoveryApp(t, f, func(input *apps.AppInput) {
		input.AuthMethods = []string{apps.AuthMethodPublicNative}
	})
	assertCode(t, f.call("GET", "/auth/callback/google?"+url.Values{"state": {state}, "code": {"provider-code"}}.Encode(), nil, []*http.Cookie{cookie}, nil), 410, "transaction_unavailable")
	assertCode(t, f.call("GET", "/auth/authorize?"+query.Encode(), nil, nil, nil), 400, "invalid_request")
}

func TestPKCEResultSecretAndConcurrentClaims(t *testing.T) {
	f := newFixture(t, nil)
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.AuthMethods = []string{apps.AuthMethodSecret, apps.AuthMethodPKCE} })
	state, cookie := startPKCE(t, f, f.app.App.RedirectURIs[0], "")
	plainCode := completePKCE(t, f, state, cookie, f.app.App.RedirectURIs[0])
	assertCode(t, publicResult(f, f.app.App.ID, plainCode, testVerifier), 410, "result_unavailable")
	if r := f.retrieve(plainCode, &f.app); r.Code != 200 {
		t.Fatalf("secret claim = %d", r.Code)
	}
	state, cookie = startPKCE(t, f, f.app.App.RedirectURIs[0], challengeFor(testVerifier))
	code := completePKCE(t, f, state, cookie, f.app.App.RedirectURIs[0])
	assertCode(t, f.retrieve(code, &f.app), 410, "result_unavailable")
	bad := `{"code":"` + code + `","code_verifier":"` + strings.Repeat("x", 43) + `"}`
	assertCode(t, f.call("POST", "/auth/result", strings.NewReader(bad), nil, &f.app), 410, "result_unavailable")
	var success atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			r := publicResult(f, f.app.App.ID, code, testVerifier)
			if r.Code == 200 {
				success.Add(1)
			} else if r.Code != 410 {
				t.Errorf("concurrent claim = %d", r.Code)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatalf("successful claims = %d", success.Load())
	}
}

func TestPKCEBasicAndCrossAppProbe(t *testing.T) {
	f := newFixture(t, nil)
	updateDiscoveryApp(t, f, func(input *apps.AppInput) { input.AuthMethods = []string{apps.AuthMethodSecret, apps.AuthMethodPKCE} })
	other := apps.AppInput{Name: f.other.App.Name, Enabled: true, AuthMethods: []string{apps.AuthMethodPKCE}, RedirectURIs: f.other.App.RedirectURIs, Providers: f.other.App.Providers}
	if _, err := f.store.Update(t.Context(), f.ownerID, f.other.App.ID, other); err != nil {
		t.Fatal(err)
	}
	state, cookie := startPKCE(t, f, f.app.App.RedirectURIs[0], challengeFor(testVerifier))
	code := completePKCE(t, f, state, cookie, f.app.App.RedirectURIs[0])
	assertCode(t, publicResult(f, f.other.App.ID, code, testVerifier), 410, "result_unavailable")
	body := `{"code":"` + code + `","code_verifier":"` + testVerifier + `"}`
	if r := f.call("POST", "/auth/result", strings.NewReader(body), nil, &f.app); r.Code != 200 {
		t.Fatalf("secret PKCE claim = %d %s", r.Code, r.Body)
	}
}

func TestPKCEStrictRequestsAndDiscovery(t *testing.T) {
	f := newFixture(t, nil)
	updateDiscoveryApp(t, f, func(input *apps.AppInput) {
		input.AuthMethods = []string{apps.AuthMethodSecret, apps.AuthMethodPKCE}
		input.RedirectURIs = []string{"http://localhost/cb"}
	})
	body := `{"app_id":"` + f.app.App.ID + `","redirect_uri":"http://localhost:5000/cb"}`
	r := f.providerRequest(strings.NewReader(body))
	r.Header.Del("Authorization")
	assertDiscoveryProviders(t, f.discoverRequest(r), "google", "github")
	for _, body := range []string{`{"code":"a","code":"b"}`, `{"code":"a","co\u0064e":"b"}`, `{"Code":"a"}`, `{"code":null}`, `{"code":"a","unknown":"x"}`, `{"code":"a","app_id":"x"}`} {
		assertCode(t, f.call("POST", "/auth/result", strings.NewReader(body), nil, &f.app), 400, "invalid_request")
	}
	for _, body := range []string{`{"app_id":"x","app_id":"y","redirect_uri":"http://localhost/cb"}`, `{"app_id":"x","redirect_uri":null}`, `{"app_id":"x","redirect_uri":"http://localhost/cb","unknown":"x"}`} {
		r := f.providerRequest(strings.NewReader(body))
		r.Header.Del("Authorization")
		assertCode(t, f.discoverRequest(r), 400, "invalid_request")
	}
	for _, verifier := range []string{"", strings.Repeat("a", 42), strings.Repeat("a", 129), strings.Repeat("a", 42) + "/"} {
		assertCode(t, publicResult(f, f.app.App.ID, "code", verifier), 400, "invalid_request")
	}
}

func TestPublicProviderDiscoveryAppFailures(t *testing.T) {
	for _, scenario := range []string{"empty", "oversized", "unknown", "secret-only", "disabled", "store closed"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, nil)
			appID := f.app.App.ID
			wantStatus, wantCode := http.StatusUnauthorized, "invalid_app"
			switch scenario {
			case "empty":
				appID = ""
			case "oversized":
				appID = strings.Repeat("a", 129)
			case "unknown":
				appID = "unknown"
			case "disabled":
				updateDiscoveryApp(t, f, func(input *apps.AppInput) {
					input.Enabled = false
					input.AuthMethods = []string{apps.AuthMethodPKCE}
				})
			case "store closed":
				if err := f.store.Close(); err != nil {
					t.Fatal(err)
				}
				wantStatus, wantCode = http.StatusInternalServerError, "internal_error"
			}
			body, err := json.Marshal(map[string]string{"app_id": appID, "redirect_uri": f.app.App.RedirectURIs[0]})
			if err != nil {
				t.Fatal(err)
			}
			r := f.providerRequest(bytes.NewReader(body))
			r.Header.Del("Authorization")
			response := f.discoverRequest(r)
			assertCode(t, response, wantStatus, wantCode)
			if wantStatus == http.StatusUnauthorized && response.Header().Get("WWW-Authenticate") != `Basic realm="uniauth"` {
				t.Fatalf("invalid App omitted challenge: %v", response.Header())
			}
		})
	}
}
