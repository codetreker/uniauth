package providers

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/go-jose/go-jose/v4"
)

type keyFetchError struct{ cause error }

func (e *keyFetchError) Error() string { return "signing key retrieval failed" }
func (e *keyFetchError) Unwrap() error { return e.cause }

type googleKeySnapshot struct {
	keys       []jose.JSONWebKey
	generation uint64
}

type googleKeyFlight struct {
	done      chan struct{}
	snapshot  googleKeySnapshot
	err       error
	abandoned bool
}

type googleKeySet struct {
	client   *http.Client
	url      string
	mu       sync.Mutex
	snapshot googleKeySnapshot
	flight   *googleKeyFlight
}

func (s *googleKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, err
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("one signature is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, &keyFetchError{err}
	}
	s.mu.Lock()
	snapshot := s.snapshot
	s.mu.Unlock()
	if payload := verifyGoogleSnapshot(snapshot, jws); payload != nil {
		return payload, nil
	}
	led := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, &keyFetchError{err}
		}
		s.mu.Lock()
		if s.snapshot.generation != snapshot.generation {
			snapshot = s.snapshot
			s.mu.Unlock()
			break
		}
		flight := s.flight
		if flight == nil {
			if led {
				s.mu.Unlock()
				return nil, &keyFetchError{errors.New("refresh abandoned")}
			}
			flight = &googleKeyFlight{done: make(chan struct{})}
			s.flight = flight
			led = true
			s.mu.Unlock()
			keys, fetchErr := s.fetch(ctx)
			s.mu.Lock()
			if fetchErr == nil {
				s.snapshot = googleKeySnapshot{keys: keys, generation: s.snapshot.generation + 1}
				flight.snapshot = s.snapshot
			} else if ctx.Err() != nil {
				flight.abandoned = true
			} else {
				flight.err = fetchErr
			}
			s.flight = nil
			close(flight.done)
			s.mu.Unlock()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, &keyFetchError{errors.Join(ctxErr, fetchErr)}
			}
		} else {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, &keyFetchError{ctx.Err()}
			case <-flight.done:
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, &keyFetchError{err}
		}
		if flight.abandoned {
			continue
		}
		if flight.err != nil {
			return nil, &keyFetchError{flight.err}
		}
		snapshot = flight.snapshot
		break
	}
	if payload := verifyGoogleSnapshot(snapshot, jws); payload != nil {
		return payload, nil
	}
	return nil, errors.New("no signing key verified signature")
}

func verifyGoogleSnapshot(snapshot googleKeySnapshot, jws *jose.JSONWebSignature) []byte {
	kid := jws.Signatures[0].Header.KeyID
	for _, key := range snapshot.keys {
		if kid == "" || kid == key.KeyID {
			if payload, err := jws.Verify(&key); err == nil {
				return payload
			}
		}
	}
	return nil
}

func (s *googleKeySet) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "uniauth")
	response, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, statusError{status: response.StatusCode}
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	keys := make([]jose.JSONWebKey, 0, len(envelope.Keys))
	var decodeErrors []error
	for _, raw := range envelope.Keys {
		var key jose.JSONWebKey
		if err := json.Unmarshal(raw, &key); err != nil {
			decodeErrors = append(decodeErrors, err)
			continue
		}
		if _, ok := key.Key.(*rsa.PublicKey); ok && key.Valid() && (key.Use == "" || key.Use == "sig") && (key.Algorithm == "" || key.Algorithm == "RS256") {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, errors.Join(append([]error{errors.New("JWKS has no usable signing keys")}, decodeErrors...)...)
	}
	return keys, nil
}
