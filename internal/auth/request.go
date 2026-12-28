package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"unicode/utf8"

	"github.com/codetreker/uniauth/internal/apps"
)

// requestFields enforces exact JSON names and rejects duplicate fields before
// callers decide which fields each authentication path accepts.
func requestFields(body io.Reader, allowed ...string) (map[string]string, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, ErrInvalidRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.Join(ErrInvalidRequest, err)
	}
	fields := make(map[string]string)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || !slices.Contains(allowed, name) {
			return nil, errors.Join(ErrInvalidRequest, err)
		}
		if _, exists := fields[name]; exists {
			return nil, ErrInvalidRequest
		}
		var value *string
		if err := decoder.Decode(&value); err != nil || value == nil {
			return nil, errors.Join(ErrInvalidRequest, err)
		}
		fields[name] = *value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, errors.Join(ErrInvalidRequest, err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.Join(ErrInvalidRequest, err)
	}
	return fields, nil
}

func (h *Handler) basicApp(ctx context.Context, r *http.Request) (apps.App, error) {
	id, secret, ok := r.BasicAuth()
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		return apps.App{}, apps.ErrUnauthorized
	}
	return h.authenticateApp(ctx, id, secret)
}

func (h *Handler) publicApp(ctx context.Context, id string, allowedMethods ...string) (apps.App, error) {
	if id == "" || len(id) > 128 || !utf8.ValidString(id) {
		return apps.App{}, apps.ErrUnauthorized
	}
	app, err := h.apps.Get(ctx, id)
	if errors.Is(err, apps.ErrNotFound) {
		return apps.App{}, apps.ErrUnauthorized
	}
	if err != nil {
		return apps.App{}, err
	}
	if !app.Enabled || !slices.ContainsFunc(allowedMethods, func(method string) bool {
		return slices.Contains(app.AuthMethods, method)
	}) {
		return apps.App{}, apps.ErrUnauthorized
	}
	return app, nil
}

func validPKCE(value string, verifier bool) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || (verifier && (c == '.' || c == '~')) {
			continue
		}
		return false
	}
	return true
}
