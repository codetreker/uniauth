package uniauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	uniauth "github.com/codetreker/uniauth/sdk/go"
)

func TestPublicConfigurationAndPKCE(t *testing.T) {
	config := uniauth.Config{BaseURL: "https://auth.example", AppID: "product", Public: true}
	c, err := uniauth.New(config)
	if err != nil {
		t.Fatal(err)
	}
	config.AppSecret = "secret"
	if _, err := uniauth.New(config); err == nil {
		t.Fatal("public secret accepted")
	}
	verifier, err := uniauth.GenerateCodeVerifier()
	if err != nil || len(verifier) != 43 {
		t.Fatalf("verifier: %q %v", verifier, err)
	}
	const rfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	if got := uniauth.CodeChallengeS256(rfcVerifier); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge: %s", got)
	}
	request := uniauth.AuthorizationRequest{Provider: uniauth.Google, RedirectURI: "com.example.app:/oauth2redirect", State: "state", CodeChallenge: uniauth.CodeChallengeS256(verifier), CodeChallengeMethod: "S256"}
	address, err := c.AuthorizationURL(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Query().Get("code_challenge") != request.CodeChallenge || parsed.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization: %v", err)
	}
	for _, pair := range [][2]string{{"", ""}, {strings.Repeat("a", 42), "S256"}, {strings.Repeat("a", 129), "S256"}, {strings.Repeat("a", 42) + ".", "S256"}, {strings.Repeat("a", 43), "plain"}, {strings.Repeat("a", 43), ""}, {"", "S256"}} {
		request.CodeChallenge, request.CodeChallengeMethod = pair[0], pair[1]
		if _, err := c.AuthorizationURL(request); err == nil {
			t.Fatalf("invalid challenge accepted: %v", pair)
		}
	}
	for _, callback := range []string{"myapp://auth/callback", "com.example.app:/oauth2redirect", "http://127.0.0.1:49152/callback"} {
		request.RedirectURI, request.CodeChallenge, request.CodeChallengeMethod = callback, strings.Repeat("a", 43), "S256"
		if _, err := c.AuthorizationURL(request); err != nil {
			t.Fatalf("valid callback %q: %v", callback, err)
		}
	}
	for _, callback := range []string{"Myapp://auth/cb", "myapp:opaque", "myapp:", "javascript://host/cb", "data:/x", "vbscript:/x", "blob:/x", "file:/x", "about:/x", "ftp:/x", "ws:/x", "wss:/x", "mailto:/x", "tel:/x", "myapp://user@host/cb", "myapp:/cb#x", "myapp:/cb?state=x", "myapp:/cb\n"} {
		request.RedirectURI = callback
		if _, err := c.AuthorizationURL(request); err == nil {
			t.Errorf("invalid callback accepted: %q", callback)
		}
	}
}

func TestNativeAndPKCERequests(t *testing.T) {
	for _, public := range []bool{false, true} {
		t.Run(map[bool]string{false: "confidential", true: "public"}[public], func(t *testing.T) {
			var path string
			var want map[string]string
			calls := 0
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "POST" || r.URL.Path != path || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
					t.Errorf("request metadata: %s %s", r.Method, r.URL.Path)
				}
				id, secret, basic := r.BasicAuth()
				if public && (basic || r.Header.Get("Authorization") != "") || !public && (!basic || id != "product" || secret != "secret") {
					t.Error("authentication changed")
				}
				var got map[string]string
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("body = %#v, want %#v, err %v", got, want, err)
				}
				provider := "google"
				if path == "/auth/native" {
					provider = "microsoft"
				}
				return response(200, "application/json", `{"provider":"`+provider+`","id":"id","email":null,"email_verified":false,"name":null,"avatar_url":null,"origin":{"value":false}}`), nil
			})
			config := uniauth.Config{BaseURL: "https://auth.example", AppID: "product", Public: public, HTTPClient: &http.Client{Transport: transport}}
			if !public {
				config.AppSecret = "secret"
			}
			c, err := uniauth.New(config)
			if err != nil {
				t.Fatal(err)
			}
			verifier := strings.Repeat("a", 43)
			path, want = "/auth/result", map[string]string{"code": "result", "code_verifier": verifier}
			if public {
				want["app_id"] = "product"
			}
			identity, err := c.ResultWithPKCE(context.Background(), "result", verifier)
			if err != nil || identity.ID != "id" {
				t.Fatalf("result: %v", err)
			}
			path, want = "/auth/native", map[string]string{"provider": "microsoft", "id_token": "token", "nonce": "nonce", "access_token": "access"}
			if public {
				want["app_id"] = "product"
			}
			identity, err = c.VerifyNative(context.Background(), uniauth.NativeVerifyRequest{Provider: uniauth.Microsoft, IDToken: "token", Nonce: "nonce", AccessToken: "access"})
			if err != nil || identity.ID != "id" || identity.Provider != uniauth.Microsoft {
				t.Fatalf("native: %v", err)
			}
			for _, invalid := range []string{strings.Repeat("a", 42), strings.Repeat("a", 129), strings.Repeat("a", 42) + "+"} {
				if _, err := c.ResultWithPKCE(context.Background(), "result", invalid); err == nil {
					t.Error("invalid verifier accepted")
				}
			}
			for _, invalid := range []uniauth.NativeVerifyRequest{{Provider: uniauth.GitHub, IDToken: "x"}, {Provider: uniauth.Google}, {Provider: uniauth.Google, IDToken: strings.Repeat("x", 8193)}, {Provider: uniauth.Google, IDToken: "x", AccessToken: "x"}, {Provider: uniauth.Microsoft, IDToken: "x", Nonce: strings.Repeat("x", 513)}, {Provider: uniauth.Microsoft, IDToken: "x", AccessToken: strings.Repeat("x", 4097)}} {
				if _, err := c.VerifyNative(context.Background(), invalid); err == nil {
					t.Error("invalid native request accepted")
				}
			}
			if _, err := c.VerifyNative(nil, uniauth.NativeVerifyRequest{}); err == nil {
				t.Fatal("nil context accepted")
			}
			if public {
				if _, err := c.ResultWithPKCE(context.Background(), "result", ""); err == nil {
					t.Fatal("public empty verifier accepted")
				}
				if _, err := c.Retrieve(context.Background(), "result"); err == nil {
					t.Fatal("public retrieval without verifier accepted")
				}
			}
			if !public {
				path, want = "/auth/result", map[string]string{"code": "result"}
				if _, err := c.ResultWithPKCE(context.Background(), "result", ""); err != nil {
					t.Fatalf("optional confidential verifier: %v", err)
				}
			}
			expectedCalls := 2
			if !public {
				expectedCalls++
			}
			if calls != expectedCalls {
				t.Fatalf("invalid request sent: %d calls", calls)
			}
		})
	}
}

func TestNativeErrorsPreserveCauses(t *testing.T) {
	cause := errors.New("private transport detail")
	c := clientFor(t, "https://auth.example", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })})
	_, err := c.VerifyNative(context.Background(), uniauth.NativeVerifyRequest{Provider: uniauth.Google, IDToken: "private token"})
	var requestErr *uniauth.RequestError
	if !errors.As(err, &requestErr) || !errors.Is(err, cause) || strings.Contains(err.Error(), "private") {
		t.Fatalf("transport error: %v", err)
	}
	c = clientFor(t, "https://auth.example", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		r := response(200, "application/json", "")
		r.Body = failingBody{readErr: cause}
		return r, nil
	})})
	_, err = c.VerifyNative(context.Background(), uniauth.NativeVerifyRequest{Provider: uniauth.Google, IDToken: "token"})
	var protocolErr *uniauth.ProtocolError
	if !errors.As(err, &protocolErr) || !errors.Is(err, cause) || protocolErr.Reason != "response_body" {
		t.Fatalf("body error: %v", err)
	}
}
