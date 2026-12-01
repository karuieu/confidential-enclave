package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"karui/enclave/internal/apps"
	"karui/enclave/internal/attest"
	"karui/enclave/internal/backendauth"
	"karui/enclave/internal/channel"
	"karui/enclave/internal/relay"
	"karui/enclave/internal/sessions"
	"karui/enclave/internal/web"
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
	grant, known := requiredGrant[method]
	if !known {
		grant = backendauth.GrantConnectors
	}
	return sendWithGrant(t, handler, account, grant, body, replyKey)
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
	return sendWithGrant(t, handler, account, backendauth.GrantConnectors, body, replyKey)
}

func sendWithGrant(t *testing.T, handler http.Handler, account string, grant backendauth.Grant, body []byte, replyKey *channel.ReplyKey) Result {
	t.Helper()
	recorder := post(handler, signedFor(account, grant, body), body)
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

func signedFor(account string, grant backendauth.Grant, body []byte) http.Header {
	switch account {
	case "":
		return http.Header{}
	case asBackend:
		return backendauth.SignOwn(testBackendPrivate, body, time.Now())
	default:
		return backendauth.Sign(testBackendPrivate, account, grant, body, time.Now())
	}
}

func post(handler http.Handler, header http.Header, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "/channel", bytes.NewReader(body))
	request.Header = header
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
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

func TestStrangerCanPingButNotCall(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	if result := callAs(t, handler, key.PublicKey(), "", MethodPing, nil); result.Value != "pong" {
		t.Errorf("unsigned ping: %+v", result)
	}
	if result := callAs(t, handler, key.PublicKey(), "", MethodSearch, web.SearchRequest{Query: "q"}); result.Error == "" {
		t.Errorf("unsigned search: %+v", result)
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
	httpRequest.Header = backendauth.Sign(forger, testAccount, backendauth.GrantConnectors, body, time.Now())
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
	for _, method := range []string{MethodSession, MethodRelay, MethodToken, MethodSearch, MethodFetch} {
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

func TestStrangersCannotUseUpTheBackendsAttestations(t *testing.T) {
	handler := New(attest.Dev{}, newKey(t), testBackendPublic)
	nonce := hex.EncodeToString(make([]byte, attest.NonceSize))
	target := "/attestation?nonce=" + nonce
	for range attestationBurst + 1 {
		get(t, handler, target)
	}
	if code := get(t, handler, target).Code; code != http.StatusTooManyRequests {
		t.Fatalf("stranger past the limit: %d", code)
	}

	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.Header = backendauth.SignOwn(testBackendPrivate, []byte(nonce), time.Now())
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Errorf("the backend after the flood: %d", recorder.Code)
	}

	stolen := httptest.NewRequest(http.MethodGet, "/attestation?nonce="+strings.Repeat("11", attest.NonceSize), nil)
	stolen.Header = request.Header
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, stolen)
	if recorder.Code != http.StatusTooManyRequests {
		t.Errorf("a signature for another nonce: %d", recorder.Code)
	}
}

func TestUnsignedRequestsStaySmall(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	padding := marshal(t, strings.Repeat("x", maxUnsignedRequestSize))
	body, _ := seal(t, key.PublicKey(), Call{Method: MethodPing, Params: padding})
	if code := post(handler, http.Header{}, body).Code; code != http.StatusRequestEntityTooLarge {
		t.Errorf("unsigned status = %d, want 413", code)
	}
	body, replyKey := seal(t, key.PublicKey(), Call{Method: MethodPing, Params: padding})
	if result := send(t, handler, testAccount, body, replyKey); result.Value != "pong" {
		t.Errorf("signed: %+v", result)
	}
}

func TestSignatureIsCheckedBeforeTheBodyIsRead(t *testing.T) {
	_, forger, _ := ed25519.GenerateKey(rand.Reader)
	body := bytes.Repeat([]byte("x"), maxSealedRequestSize)
	request := httptest.NewRequest(http.MethodPost, "/channel", failingReader{t})
	request.Header = backendauth.Sign(forger, testAccount, backendauth.GrantConnectors, body, time.Now())
	recorder := httptest.NewRecorder()
	New(attest.Dev{}, newKey(t), testBackendPublic).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", recorder.Code)
	}
}

type failingReader struct{ t *testing.T }

func (r failingReader) Read([]byte) (int, error) {
	r.t.Error("the body of a forged request was read")
	return 0, errors.New("stop")
}

func TestBodyHasToBeTheSignedOne(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	signedBody, _ := seal(t, key.PublicKey(), Call{Method: MethodSession})
	otherBody, _ := seal(t, key.PublicKey(), Call{Method: MethodSession})
	if code := post(handler, signedFor(testAccount, backendauth.GrantSession, signedBody), otherBody).Code; code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", code)
	}
}

func TestCallsNeedTheGrantOfTheirKind(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	session := newSession(t, handler, key.PublicKey(), testAccount)
	for method, grant := range map[string]backendauth.Grant{
		MethodRelay:  backendauth.GrantSearch,
		MethodToken:  backendauth.GrantFetch,
		MethodSearch: backendauth.GrantConnectors,
		MethodFetch:  backendauth.GrantSession,
		MethodImage:  backendauth.GrantSearch,
	} {
		body, replyKey := seal(t, key.PublicKey(), Call{Method: method, Session: session, Params: marshal(t, map[string]string{})})
		if result := sendWithGrant(t, handler, testAccount, grant, body, replyKey); result.Error != "the backend did not allow this call" {
			t.Errorf("%s under %s: %+v", method, grant, result)
		}
	}
}

func TestAnyGrantOpensASession(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	body, replyKey := seal(t, key.PublicKey(), Call{Method: MethodSession})
	if result := sendWithGrant(t, handler, testAccount, backendauth.GrantSession, body, replyKey); result.Error != "" || result.Value == "" {
		t.Errorf("result = %+v", result)
	}
}

func TestOnlyAFailedSearchIsMarkedInTheClear(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	session := newSession(t, handler, key.PublicKey(), testAccount)
	searchBody, _ := seal(t, key.PublicKey(), Call{Method: MethodSearch, Session: session, Params: marshal(t, web.SearchRequest{Query: "q"})})
	failed := post(handler, signedFor(testAccount, backendauth.GrantSearch, searchBody), searchBody)
	if failed.Header().Get(backendauth.HeaderCallFailed) == "" {
		t.Error("a search that could not run is not marked")
	}
	relayBody, _ := seal(t, key.PublicKey(), Call{Method: MethodRelay, Session: session, Params: marshal(t, relay.Request{URL: "https://127.0.0.1/"})})
	refused := post(handler, signedFor(testAccount, backendauth.GrantConnectors, relayBody), relayBody)
	if refused.Header().Get(backendauth.HeaderCallFailed) != "" {
		t.Error("a connector call's outcome is visible to the backend")
	}
}

func TestImageIsAllowedByTheFetchGrant(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	request := web.FetchRequest{URL: "http://127.0.0.1/card.png"}
	if result := call(t, handler, key.PublicKey(), MethodImage, request); result.Error != web.ErrFetchBlocked.Error() {
		t.Errorf("result = %+v", result)
	}
}

func TestSearchKeyComesWithTheApps(t *testing.T) {
	key := newKey(t)
	handler := New(attest.Dev{}, key, testBackendPublic)
	search := web.SearchRequest{Query: " "}
	config := testApps
	config.SearchKey = "key"
	callAs(t, handler, key.PublicKey(), asBackend, MethodApps, config)
	if result := call(t, handler, key.PublicKey(), MethodSearch, search); result.Error != web.ErrEmptyQuery.Error() {
		t.Errorf("result = %+v", result)
	}
	if result := call(t, handler, key.PublicKey(), MethodFetch, web.FetchRequest{URL: "http://127.0.0.1/"}); result.Error != web.ErrFetchBlocked.Error() {
		t.Errorf("fetch of a private address: %+v", result)
	}
}

func TestBusyEnclaveRefusesInsteadOfQueueingForever(t *testing.T) {
	c := calls{outgoing: make(chan struct{}, 1)}
	release, err := c.takeOutgoingSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.takeOutgoingSlot(ended); !errors.Is(err, errBusy) {
		t.Errorf("err = %v, want errBusy", err)
	}
	release()
	if _, err := c.takeOutgoingSlot(context.Background()); err != nil {
		t.Errorf("after release: %v", err)
	}
}

func TestConnectionsPastTheLimitsAreClosed(t *testing.T) {
	listener := &limitedListener{perAddr: map[netip.Addr]int{}}
	one, two := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for range maxConnectionsPerAddr {
		if !listener.take(one) {
			t.Fatal("refused below the limit")
		}
	}
	if listener.take(one) {
		t.Error("one address went past its limit")
	}
	if !listener.take(two) {
		t.Error("another address was refused")
	}
	listener.give(one)
	if !listener.take(one) {
		t.Error("a closed connection did not free its place")
	}
	listener.total = maxConnections
	if listener.take(netip.MustParseAddr("192.0.2.3")) {
		t.Error("the total limit did not hold")
	}
}

func TestClosingAConnectionFreesItsPlaceOnce(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := LimitConnections(inner).(*limitedListener)
	defer listener.Close()
	dialed, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	conn.Close()
	if listener.total != 0 || len(listener.perAddr) != 0 {
		t.Errorf("total = %d, per address = %v", listener.total, listener.perAddr)
	}
}
