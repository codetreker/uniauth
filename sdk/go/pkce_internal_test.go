package uniauth

import (
	"errors"
	"io"
	"testing"
)

func TestGenerateCodeVerifierRandomFailure(t *testing.T) {
	verifier, err := generateCodeVerifier(errorReader{})
	if verifier != "" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("verifier=%q, error=%v", verifier, err)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
