package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"karui/enclave/internal/attest"
)

type failingAttester struct{}

func (failingAttester) Attest([]byte, []byte) (attest.Evidence, error) {
	return attest.Evidence{}, errors.New("module unavailable")
}

func get(t *testing.T, handler http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	return recorder
}

func TestAttestationBindsNonceAndKey(t *testing.T) {
	publicKey := bytes.Repeat([]byte{0x11}, 32)
	nonce := bytes.Repeat([]byte{0x22}, attest.NonceSize)
	handler := New(attest.Dev{}, publicKey)

	recorder := get(t, handler, "/attestation?nonce="+hex.EncodeToString(nonce))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	var evidence attest.Evidence
	if err := json.Unmarshal(recorder.Body.Bytes(), &evidence); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	verified, err := attest.Verify(evidence, attest.Policy{Nonce: nonce, AllowDev: true})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !bytes.Equal(verified.PublicKey, publicKey) {
		t.Errorf("public key = %x, want %x", verified.PublicKey, publicKey)
	}
}

func TestAttestationRejectsBadNonce(t *testing.T) {
	handler := New(attest.Dev{}, nil)
	for _, nonce := range []string{"", "zz", "0011", hex.EncodeToString(make([]byte, 33))} {
		if recorder := get(t, handler, "/attestation?nonce="+nonce); recorder.Code != http.StatusBadRequest {
			t.Errorf("nonce %q: status = %d, want 400", nonce, recorder.Code)
		}
	}
}

func TestAttestationFailureIsNotLeaked(t *testing.T) {
	nonce := hex.EncodeToString(make([]byte, attest.NonceSize))
	recorder := get(t, New(failingAttester{}, nil), "/attestation?nonce="+nonce)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if bytes.Contains(recorder.Body.Bytes(), []byte("module unavailable")) {
		t.Error("internal error text reached the client")
	}
}

func TestAttestationIsRateLimited(t *testing.T) {
	handler := New(attest.Dev{}, nil)
	target := "/attestation?nonce=" + hex.EncodeToString(make([]byte, attest.NonceSize))

	limited := false
	for range attestationBurst + 1 {
		limited = get(t, handler, target).Code == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("a burst above the limit was served")
	}
}
