package auth

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"
	"unicode/utf8"

	"github.com/codetreker/uniauth/internal/apps"
	"github.com/codetreker/uniauth/internal/providers"
)

func (h *Handler) verifyNative(w http.ResponseWriter, r *http.Request) {
	r, ok := h.begin(w, r)
	if !ok {
		return
	}
	fail := func(status int, code, message string, cause ...error) {
		h.log(r, "native_verify", code, cause...)
		writeError(w, status, code, message)
	}
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(h.ctx, cancel)
	defer stop()
	defer cancel()

	secretAuthenticated := len(r.Header.Values("Authorization")) != 0
	var app apps.App
	var err error
	if secretAuthenticated {
		app, err = h.basicApp(ctx, r)
		if h.nativeAppError(w, r, err) {
			return
		}
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		fail(http.StatusBadRequest, "invalid_request", "The native request requires application/json.")
		return
	}
	fields, err := requestFields(http.MaxBytesReader(w, r.Body, 16<<10), "app_id", "provider", "id_token", "nonce", "access_token")
	if h.ctx.Err() != nil {
		fail(http.StatusServiceUnavailable, "service_unavailable", "Authentication is unavailable.", err)
		return
	}
	if ctx.Err() != nil {
		fail(http.StatusInternalServerError, "internal_error", "Authentication could not be completed.", errors.Join(err, ctx.Err()))
		return
	}
	appID, hasAppID := fields["app_id"]
	name := fields["provider"]
	idToken := fields["id_token"]
	nonce, hasNonce := fields["nonce"]
	accessToken, hasAccessToken := fields["access_token"]
	if err != nil || (secretAuthenticated && hasAppID) || (!secretAuthenticated && (!hasAppID || !validNativeField(appID, 128))) ||
		(name != "google" && name != "microsoft") || !validNativeField(idToken, 8192) ||
		(hasNonce && !validNativeField(nonce, 512)) || (hasAccessToken && !validNativeField(accessToken, 4096)) ||
		(name == "google" && hasAccessToken) {
		fail(http.StatusBadRequest, "invalid_request", "The native request is invalid.", err)
		return
	}
	if !secretAuthenticated {
		app, err = h.nativePublicApp(ctx, appID)
		if h.nativeAppError(w, r, err) {
			return
		}
	}
	provider, available := h.providers[name]
	verifier, supportsNative := provider.(providers.NativeVerifier)
	if !available || !supportsNative || !slices.Contains(app.Providers, name) {
		fail(http.StatusBadRequest, "invalid_request", "The selected provider is unavailable.")
		return
	}
	metadata := r.Context().Value(metadataKey{}).(requestMetadata)
	metadata.appID, metadata.provider, metadata.operationID = app.ID, name, token(16)
	r = r.WithContext(context.WithValue(ctx, metadataKey{}, metadata))
	verifyCtx, verifyCancel := context.WithTimeout(r.Context(), h.config.CallbackTimeout)
	defer verifyCancel()
	verifyCtx = providers.WithLogger(verifyCtx, h.config.Logger.With("request_id", metadata.requestID, "operation_id", metadata.operationID, "app_id", metadata.appID, "provider", metadata.provider))
	identity, err := verifier.VerifyNative(verifyCtx, providers.NativeVerifyRequest{IDToken: idToken, Nonce: nonce, AccessToken: accessToken})
	if h.ctx.Err() != nil {
		fail(http.StatusServiceUnavailable, "service_unavailable", "Authentication is unavailable.")
		return
	}
	if err != nil || verifyCtx.Err() != nil {
		if errors.Is(err, providers.ErrInvalidToken) && verifyCtx.Err() == nil {
			fail(http.StatusUnauthorized, "invalid_token", "The identity token is invalid.", err)
		} else {
			fail(http.StatusBadGateway, "provider_failed", "The provider could not verify the identity.", errors.Join(err, verifyCtx.Err()))
		}
		return
	}
	if identity.Provider != name || identity.ID == "" || identity.Origin == nil {
		fail(http.StatusBadGateway, "provider_failed", "The provider could not verify the identity.")
		return
	}
	payload, err := json.Marshal(identity)
	if err != nil {
		fail(http.StatusBadGateway, "provider_failed", "The provider could not verify the identity.", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(payload); err != nil {
		h.log(r, "native_verify", "response_write_failed", err)
		return
	}
	h.log(r, "native_verify", "")
}

func validNativeField(value string, max int) bool {
	return value != "" && len(value) <= max && utf8.ValidString(value)
}

func (h *Handler) nativePublicApp(ctx context.Context, id string) (apps.App, error) {
	app, err := h.apps.Get(ctx, id)
	if errors.Is(err, apps.ErrNotFound) {
		return apps.App{}, apps.ErrUnauthorized
	}
	if err != nil {
		return apps.App{}, err
	}
	if !app.Enabled || !slices.Contains(app.AuthMethods, apps.AuthMethodPublicNative) {
		return apps.App{}, apps.ErrUnauthorized
	}
	return app, nil
}

func (h *Handler) nativeAppError(w http.ResponseWriter, r *http.Request, err error) bool {
	if h.ctx.Err() != nil {
		h.log(r, "native_verify", "service_unavailable")
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "Authentication is unavailable.")
		return true
	}
	if err == nil {
		return false
	}
	if errors.Is(err, apps.ErrUnauthorized) {
		w.Header().Set("WWW-Authenticate", `Basic realm="uniauth"`)
		h.log(r, "native_verify", "invalid_app")
		writeError(w, http.StatusUnauthorized, "invalid_app", "Application authentication failed.")
	} else {
		h.log(r, "native_verify", "internal_error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Authentication could not be completed.")
	}
	return true
}
