package server

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"karui/enclave/internal/attest"
	"karui/enclave/internal/backendauth"
	"karui/enclave/internal/channel"
	"karui/enclave/internal/keys"
)

type failingAttester struct{}

func (failingAttester) Attest([]byte, []byte) (attest.Evidence, error) {
	return attest.Evidence{}, errors.New("module unavailable")
}

func newKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

const testAccount = "account-1"

var testBackendPublic, testBackendPrivate, _ = ed25519.GenerateKey(rand.Reader)

// call seals a call to the enclave, signed by the backend for testAccount,
// and returns the opened result.
func call(t *testing.T, handler http.Handler, key *ecdh.PublicKey, method string, params any) Result {
	t.Helper()
	return callAs(t, handler, key, testAccount, method, params)
}

// callAs is call for a chosen account; an empty account sends the request
// without the backend's signature, as a stranger would.
func callAs(t *testing.T, handler http.Handler, key *ecdh.PublicKey, account, method string, params any) Result {
	t.Helper()
	rawParams, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := json.Marshal(Call{Method: method, Params: rawParams})
	if err != nil {
		t.Fatal(err)
	}
	request, replyKey, err := channel.Seal(key, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	httpRequest := httptest.NewRequest(http.MethodPost, "/channel", bytes.NewReader(body))
	if account != "" {
		httpRequest.Header = backendauth.Sign(testBackendPrivate, account, body, time.Now())
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httpRequest)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if bytes.Contains(recorder.Body.Bytes(), []byte("pong")) || bytes.Contains(recorder.Body.Bytes(), []byte("unknown")) {
		t.Fatal("reply travels in the clear")
	}
	var reply channel.Reply
	if err := json.Unmarshal(recorder.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode reply: %v", err)
	}
	answer, err := replyKey.Open(reply)
	if err != nil {
		t.Fatalf("open reply: %v", err)
	}
	var result Result
	if err := json.Unmarshal(answer, &result); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	return result
}

func get(t *testing.T, handler http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	return recorder
}

func TestAttestationBindsNonceAndKey(t *testing.T) {
	key := newKey(t)
	publicKey := key.PublicKey().Bytes()
	nonce := bytes.Repeat([]byte{0x22}, attest.NonceSize)
	handler := New(attest.Dev{}, key, testBackendPublic)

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
	handler := New(attest.Dev{}, newKey(t), testBackendPublic)
	for _, nonce := range []string{"", "zz", "0011", hex.EncodeToString(make([]byte, 33))} {
		if recorder := get(t, handler, "/attestation?nonce="+nonce); recorder.Code != http.StatusBadRequest {
			t.Errorf("nonce %q: status = %d, want 400", nonce, recorder.Code)
		}
	}
}

func TestAttestationFailureIsNotLeaked(t *testing.T) {
	nonce := hex.EncodeToString(make([]byte, attest.NonceSize))
	recorder := get(t, New(failingAttester{}, newKey(t), testBackendPublic), "/attestation?nonce="+nonce)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if bytes.Contains(recorder.Body.Bytes(), []byte("module unavailable")) {
		t.Error("internal error text reached the client")
	}
}

func TestAttestationIsRateLimited(t *testing.T) {
	handler := New(attest.Dev{}, newKey(t), testBackendPublic)
	target := "/attestation?nonce=" + hex.EncodeToString(make([]byte, attest.NonceSize))

	limited := false
	for range attestationBurst + 1 {
		limited = get(t, handler, target).Code == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("a burst above the limit was served")
	}
}

func TestChannelAnswersSealedPing(t *testing.T) {
	key := newKey(t)
	result := call(t, New(attest.Dev{}, key, testBackendPublic), key.PublicKey(), MethodPing, nil)
	if result.Value != "pong" || result.Error != "" {
		t.Errorf("result = %+v", result)
	}
}

func TestChannelSealsErrorsToo(t *testing.T) {
	key := newKey(t)
	result := call(t, New(attest.Dev{}, key, testBackendPublic), key.PublicKey(), "no-such-method", nil)
	if result.Error != "unknown method" {
		t.Errorf("result = %+v", result)
	}
}

func TestChannelRejectsRequestForAnotherKey(t *testing.T) {
	request, _, err := channel.Seal(newKey(t).PublicKey(), []byte(`{"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(request)
	recorder := httptest.NewRecorder()
	New(attest.Dev{}, newKey(t), testBackendPublic).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/channel", bytes.NewReader(body)))
	if recorder.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", recorder.Code)
	}
}

func TestProvisionedKeyIsHeldUntilRestart(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	userKey := bytes.Repeat([]byte{0x42}, keys.KeySize)
	id := keys.ID(keys.PurposeTasks, userKey)
	held := ProvisionedParams{Purpose: keys.PurposeTasks, KeyID: id}

	if result := call(t, handler, key.PublicKey(), MethodProvisioned, held); result.Value != false {
		t.Fatalf("before provisioning: %+v", result)
	}
	result := call(t, handler, key.PublicKey(), MethodProvision, ProvisionParams{Purpose: keys.PurposeTasks, Key: userKey})
	if result.Value != id {
		t.Fatalf("provision: %+v", result)
	}
	if result := call(t, handler, key.PublicKey(), MethodProvisioned, held); result.Value != true {
		t.Errorf("after provisioning: %+v", result)
	}
	// A restart is a new handler with a new store.
	if result := call(t, New(attest.Dev{}, key, testBackendPublic), key.PublicKey(), MethodProvisioned, held); result.Value != false {
		t.Errorf("after restart: %+v", result)
	}
}

func TestProvisionRejectsUnusableKeys(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	for name, params := range map[string]ProvisionParams{
		"unknown purpose": {Purpose: "memory", Key: bytes.Repeat([]byte{1}, keys.KeySize)},
		"short key":       {Purpose: keys.PurposeTasks, Key: []byte{1}},
	} {
		if result := call(t, handler, key.PublicKey(), MethodProvision, params); result.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStrangerCanPingButNotTouchKeys(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	if result := callAs(t, handler, key.PublicKey(), "", MethodPing, nil); result.Value != "pong" {
		t.Errorf("unsigned ping: %+v", result)
	}
	params := ProvisionParams{Purpose: keys.PurposeTasks, Key: bytes.Repeat([]byte{0x42}, keys.KeySize)}
	if result := callAs(t, handler, key.PublicKey(), "", MethodProvision, params); result.Error == "" {
		t.Errorf("unsigned provision: %+v", result)
	}
}

func TestAccountsDoNotSeeEachOthersKeys(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	userKey := bytes.Repeat([]byte{0x42}, keys.KeySize)
	call(t, handler, key.PublicKey(), MethodProvision, ProvisionParams{Purpose: keys.PurposeTasks, Key: userKey})

	held := ProvisionedParams{Purpose: keys.PurposeTasks, KeyID: keys.ID(keys.PurposeTasks, userKey)}
	if result := callAs(t, handler, key.PublicKey(), "account-2", MethodProvisioned, held); result.Value != false {
		t.Errorf("another account sees the key: %+v", result)
	}
}

func TestChannelRejectsForgedBackendSignature(t *testing.T) {
	key := newKey(t)
	request, _, err := channel.Seal(key.PublicKey(), []byte(`{"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(request)
	_, forger, _ := ed25519.GenerateKey(rand.Reader)
	httpRequest := httptest.NewRequest(http.MethodPost, "/channel", bytes.NewReader(body))
	httpRequest.Header = backendauth.Sign(forger, testAccount, body, time.Now())
	recorder := httptest.NewRecorder()
	New(attest.Dev{}, key, testBackendPublic).ServeHTTP(recorder, httpRequest)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", recorder.Code)
	}
}
