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
)

func (h *Handler) discoverProviders(w http.ResponseWriter, r *http.Request) {
	r, ok := h.begin(w, r)
	if !ok {
		return
	}
	fail := func(status int, code, message string, cause ...error) {
		h.log(r, "provider_discovery", code, cause...)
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
		if h.ctx.Err() != nil {
			fail(http.StatusServiceUnavailable, "service_unavailable", "Authentication is unavailable.")
			return
		}
		if err != nil {
			if errors.Is(err, apps.ErrUnauthorized) {
				w.Header().Set("WWW-Authenticate", `Basic realm="uniauth"`)
				fail(http.StatusUnauthorized, "invalid_app", "Application authentication failed.")
			} else {
				fail(http.StatusInternalServerError, "internal_error", "Authentication could not be completed.", err)
			}
			return
		}
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		fail(http.StatusBadRequest, "invalid_request", "The provider request requires application/json.")
		return
	}
	fields, err := requestFields(http.MaxBytesReader(w, r.Body, 16<<10), "app_id", "redirect_uri")
	if h.ctx.Err() != nil {
		fail(http.StatusServiceUnavailable, "service_unavailable", "Authentication is unavailable.", err)
		return
	}
	if ctx.Err() != nil {
		fail(http.StatusInternalServerError, "internal_error", "Authentication could not be completed.", errors.Join(err, ctx.Err()))
		return
	}
	redirectURI := fields["redirect_uri"]
	_, hasAppID := fields["app_id"]
	if err != nil || redirectURI == "" || len(redirectURI) > 2048 || !utf8.ValidString(redirectURI) || (secretAuthenticated && hasAppID) || (!secretAuthenticated && !hasAppID) {
		fail(http.StatusBadRequest, "invalid_request", "The provider request is invalid.", err)
		return
	}
	if !secretAuthenticated {
		app, err = h.publicApp(ctx, fields["app_id"])
		if h.ctx.Err() != nil {
			fail(http.StatusServiceUnavailable, "service_unavailable", "Authentication is unavailable.")
			return
		}
		if err != nil {
			if errors.Is(err, apps.ErrUnauthorized) {
				w.Header().Set("WWW-Authenticate", `Basic realm="uniauth"`)
				fail(http.StatusUnauthorized, "invalid_app", "Application authentication failed.")
			} else {
				fail(http.StatusInternalServerError, "internal_error", "Authentication could not be completed.", err)
			}
			return
		}
	}
	metadata := r.Context().Value(metadataKey{}).(requestMetadata)
	metadata.appID = app.ID
	r = r.WithContext(context.WithValue(ctx, metadataKey{}, metadata))
	if !apps.MatchRedirectURI(app.RedirectURIs, redirectURI) {
		fail(http.StatusBadRequest, "invalid_request", "The provider request is invalid.")
		return
	}
	names := make([]string, 0, len(h.providers))
	for _, name := range []string{"microsoft", "google", "github"} {
		if _, available := h.providers[name]; available && slices.Contains(app.Providers, name) {
			names = append(names, name)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(struct {
		Providers []string `json:"providers"`
	}{Providers: names}); err != nil {
		h.log(r, "provider_discovery", "response_write_failed", err)
		return
	}
	h.log(r, "provider_discovery", "")
}
