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

	"karui/enclave/internal/apps"
	"karui/enclave/internal/attest"
	"karui/enclave/internal/backendauth"
	"karui/enclave/internal/channel"
	"karui/enclave/internal/keys"
	"karui/enclave/internal/relay"
	"karui/enclave/internal/sessions"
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

const (
	testAccount = "account-1"
	// asBackend sends a request as the backend's own, not for an account.
	asBackend = "\x00backend"
)

var testBackendPublic, testBackendPrivate, _ = ed25519.GenerateKey(rand.Reader)

// call seals a call to the enclave, signed by the backend for testAccount,
// and returns the opened result.
func call(t *testing.T, handler http.Handler, key *ecdh.PublicKey, method string, params any) Result {
	t.Helper()
	return callAs(t, handler, key, testAccount, method, params)
}

// callAs is call for a chosen account; an empty account sends the request
// without the backend's signature, as a stranger would. A signed call runs
// in a session of its own.
func callAs(t *testing.T, handler http.Handler, key *ecdh.PublicKey, account, method string, params any) Result {
	t.Helper()
	session := ""
	if account != "" && account != asBackend && method != MethodPing && method != MethodSession {
		session = newSession(t, handler, key, account)
	}
	body, replyKey := seal(t, key, Call{Method: method, Session: session, Params: marshal(t, params)})
	return send(t, handler, account, body, replyKey)
}

func newSession(t *testing.T, handler http.Handler, key *ecdh.PublicKey, account string) string {
	t.Helper()
	body, replyKey := seal(t, key, Call{Method: MethodSession})
	id, ok := send(t, handler, account, body, replyKey).Value.(string)
	if !ok || id == "" {
		t.Fatal("no session was opened")
	}
	return id
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func seal(t *testing.T, key *ecdh.PublicKey, call Call) ([]byte, *channel.ReplyKey) {
	t.Helper()
	request, replyKey, err := channel.Seal(key, marshal(t, call))
	if err != nil {
		t.Fatal(err)
	}
	return marshal(t, request), replyKey
}

// send posts a sealed request, signed by the backend for the account unless
// the account is empty, and returns the opened result.
func send(t *testing.T, handler http.Handler, account string, body []byte, replyKey *channel.ReplyKey) Result {
	t.Helper()
	httpRequest := httptest.NewRequest(http.MethodPost, "/channel", bytes.NewReader(body))
	switch account {
	case "":
	case asBackend:
		httpRequest.Header = backendauth.SignOwn(testBackendPrivate, body, time.Now())
	default:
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

func TestRelayNeedsTheBackendsSignature(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	request := relay.Request{URL: "https://127.0.0.1/mcp"}

	if result := callAs(t, handler, key.PublicKey(), "", MethodRelay, request); result.Error != "call needs a request signed by the backend for an account" {
		t.Errorf("unsigned relay: %+v", result)
	}
	// Signed, the call reaches the relay, which refuses the loopback address.
	if result := call(t, handler, key.PublicKey(), MethodRelay, request); result.Error != relay.ErrBlocked.Error() {
		t.Errorf("signed relay: %+v", result)
	}
}

func TestSealedRequestIsAnsweredOnce(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	session := newSession(t, handler, key.PublicKey(), testAccount)
	params := marshal(t, relay.Request{URL: "https://127.0.0.1/mcp"})
	body, replyKey := seal(t, key.PublicKey(), Call{Method: MethodRelay, Session: session, Params: params})

	if result := send(t, handler, testAccount, body, replyKey); result.Error != relay.ErrBlocked.Error() {
		t.Fatalf("first time: %+v", result)
	}
	if result := send(t, handler, testAccount, body, replyKey); result.Error != sessions.ErrRepeated.Error() {
		t.Errorf("sent again: %+v", result)
	}
}

func TestCallsNeedASession(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	session := newSession(t, handler, key.PublicKey(), testAccount)
	params := marshal(t, relay.Request{URL: "https://127.0.0.1/mcp"})

	for name, attempt := range map[string]struct{ account, session string }{
		"no session":                {testAccount, ""},
		"another account's session": {"account-2", session},
	} {
		body, replyKey := seal(t, key.PublicKey(), Call{Method: MethodRelay, Session: attempt.session, Params: params})
		if result := send(t, handler, attempt.account, body, replyKey); result.Error != sessions.ErrExpired.Error() {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

func TestStrangerCannotOpenASession(t *testing.T) {
	key := newKey(t)
	body, replyKey := seal(t, key.PublicKey(), Call{Method: MethodSession})
	result := send(t, New(attest.Dev{}, key, testBackendPublic), "", body, replyKey)
	if result.Error != "call needs a request signed by the backend for an account" {
		t.Errorf("unsigned session: %+v", result)
	}
}

var testApps = apps.Config{
	RedirectURI: "https://karui.eu/connectors/callback",
	Apps:        map[string]apps.App{"github": {ClientID: "id", ClientSecret: "secret"}},
}

func TestOnlyTheBackendSetsTheApps(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)

	for name, account := range map[string]string{"a stranger": "", "an account": testAccount} {
		if result := callAs(t, handler, key.PublicKey(), account, MethodApps, testApps); result.Error != "only the backend sets the apps" {
			t.Errorf("%s: %+v", name, result)
		}
	}
	if result := callAs(t, handler, key.PublicKey(), asBackend, MethodApps, testApps); result.Value != float64(1) {
		t.Errorf("the backend: %+v", result)
	}
}

func TestBackendActsForNoAccount(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	for _, method := range []string{MethodSession, MethodRelay, MethodToken, MethodProvision} {
		if result := callAs(t, handler, key.PublicKey(), asBackend, method, nil); result.Error != "call needs a request signed by the backend for an account" {
			t.Errorf("%s: %+v", method, result)
		}
	}
}

func TestTokenExchangeNeedsTheAppsSecret(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	// A grant the enclave refuses, so the test never reaches out to GitHub:
	// the refusal comes only once the app is known.
	request := apps.TokenRequest{App: "github", GrantType: "client_credentials"}

	if result := call(t, handler, key.PublicKey(), MethodToken, request); result.Error != apps.ErrUnknownApp.Error() {
		t.Errorf("before the backend handed over: %+v", result)
	}
	callAs(t, handler, key.PublicKey(), asBackend, MethodApps, testApps)
	if result := call(t, handler, key.PublicKey(), MethodToken, request); result.Error != apps.ErrInvalidRequest.Error() {
		t.Errorf("after the backend handed over: %+v", result)
	}
}
