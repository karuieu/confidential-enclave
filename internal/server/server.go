package server

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/time/rate"

	"karui/enclave/internal/apps"
	"karui/enclave/internal/attest"
	"karui/enclave/internal/backendauth"
	"karui/enclave/internal/channel"
	"karui/enclave/internal/relay"
	"karui/enclave/internal/sessions"
	"karui/enclave/internal/web"
)

// Attestation uses the secure processor, so limit requests before they queue.
// Reserve a separate quota for the backend.
const (
	attestationsPerSecond        = 5
	attestationBurst             = 10
	backendAttestationsPerSecond = 20
	backendAttestationBurst      = 40
)

const (
	// A sealed request can carry a connector call with a document in it.
	maxSealedRequestSize = 1 << 20
	// Without the backend's signature only a ping is answered, and it is small.
	maxUnsignedRequestSize = 4 << 10

	// Calls that go out hold their answers in memory, so only so many run at once.
	maxOutgoingCalls = 64
	outgoingCallWait = 5 * time.Second
)

// hybridChannel is what an app asks for at /attestation?channel=.
const hybridChannel = "2"

var errBusy = errors.New("Karui's enclave is busy. Try again in a moment.")

const (
	// MethodPing lets a caller prove that the enclave holds the attested key.
	MethodPing = "ping"
	// MethodSession returns a session ID for account calls.
	MethodSession = "session"
	// MethodRelay accepts a relay.Request and returns a relay.Response.
	MethodRelay = "relay"
	// MethodToken exchanges an apps.TokenRequest for tokens in a relay.Response.
	MethodToken = "token"
	// MethodSearch accepts a web.SearchRequest and returns a web.SearchResponse.
	MethodSearch = "search"
	// MethodFetch accepts a web.FetchRequest and returns a web.FetchResponse.
	MethodFetch = "fetch"
	// MethodImage reads a card image from a web.FetchRequest and returns a web.ImageResponse.
	MethodImage = "image"
	// MethodApps provisions credentials from an apps.Config. Only the backend may call it.
	MethodApps = "apps"
)

// accountMethods holds every call an account makes, with the grant the backend
// must give it. A method missing here is unknown.
var accountMethods = map[string]accountMethod{
	MethodRelay: {backendauth.GrantConnectors, handler(func(ctx context.Context, c calls, request relay.Request) (relay.Response, error) {
		return c.relay.Forward(ctx, request)
	})},
	MethodToken: {backendauth.GrantConnectors, handler(func(ctx context.Context, c calls, request apps.TokenRequest) (relay.Response, error) {
		return c.apps.Exchange(ctx, request)
	})},
	MethodSearch: {backendauth.GrantSearch, handler(func(ctx context.Context, c calls, request web.SearchRequest) (web.SearchResponse, error) {
		return c.web.Search(ctx, request)
	})},
	MethodFetch: {backendauth.GrantFetch, handler(func(ctx context.Context, c calls, request web.FetchRequest) (web.FetchResponse, error) {
		return c.web.Fetch(ctx, request)
	})},
	MethodImage: {backendauth.GrantFetch, handler(func(ctx context.Context, c calls, request web.FetchRequest) (web.ImageResponse, error) {
		return c.web.Image(ctx, request)
	})},
}

type accountMethod struct {
	grant backendauth.Grant
	run   func(ctx context.Context, c calls, params json.RawMessage) Result
}

// Call is the plaintext of a sealed request.
type Call struct {
	Method string `json:"method"`
	// Session is the ID required by relay, token, search, fetch, and image calls.
	Session string          `json:"session,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Result is the plaintext of a sealed reply. Exactly one field is set.
type Result struct {
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// New uses the backend's public key to verify signatures on forwarded calls.
// The enclave's keys live only in this process's memory: a restart makes new
// ones.
func New(attester attest.Attester, backendKey ed25519.PublicKey) (http.Handler, error) {
	keys, err := channel.NewKeys()
	if err != nil {
		return nil, err
	}
	return newHandler(attester, keys, backendKey), nil
}

func newHandler(attester attest.Attester, keys *channel.Keys, backendKey ed25519.PublicKey) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /attestation", attestationHandler(attester, keys, backendKey))
	connectors := relay.New(relay.IsPublicHTTPS)
	calls := calls{
		sessions: sessions.NewStore(),
		relay:    connectors,
		apps:     apps.NewStore(connectors),
		web:      web.New(relay.IsPublicWeb),
		outgoing: make(chan struct{}, maxOutgoingCalls),
	}
	mux.Handle("POST /channel", channelHandler(keys, backendKey, calls))
	return mux
}

func attestationHandler(attester attest.Attester, keys *channel.Keys, backendKey ed25519.PublicKey) http.HandlerFunc {
	strangers := rate.NewLimiter(attestationsPerSecond, attestationBurst)
	backend := rate.NewLimiter(backendAttestationsPerSecond, backendAttestationBurst)
	return func(w http.ResponseWriter, r *http.Request) {
		limiter := strangers
		if signedByBackend(backendKey, r) {
			limiter = backend
		}
		if !limiter.Allow() {
			http.Error(w, "too many attestation requests", http.StatusTooManyRequests)
			return
		}
		nonce, err := hex.DecodeString(r.URL.Query().Get("nonce"))
		if err != nil || len(nonce) != attest.NonceSize {
			http.Error(w, "nonce must be 32 hex-encoded bytes", http.StatusBadRequest)
			return
		}
		// The evidence is for one key. Apps released before the hybrid key name no channel.
		publicKey := keys.X25519PublicKey()
		if r.URL.Query().Get("channel") == hybridChannel {
			publicKey = keys.HybridPublicKey()
		}
		evidence, err := attester.Attest(nonce, publicKey)
		if err != nil {
			slog.Error("attestation failed", "error", err)
			http.Error(w, "attestation unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, evidence)
	}
}

// Verify the signature against the nonce before using the backend's quota.
func signedByBackend(backendKey ed25519.PublicKey, r *http.Request) bool {
	signer, err := backendauth.Identify(backendKey, r.Header, time.Now())
	return err == nil && signer.Backend && backendauth.BodyMatches(r.Header, []byte(r.URL.Query().Get("nonce")))
}

func channelHandler(keys *channel.Keys, backendKey ed25519.PublicKey, calls calls) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		signer, err := backendauth.Identify(backendKey, r.Header, time.Now())
		unsigned := errors.Is(err, backendauth.ErrUnsigned)
		if err != nil && !unsigned {
			http.Error(w, "backend signature rejected", http.StatusUnauthorized)
			return
		}
		limit := int64(maxSealedRequestSize)
		if unsigned {
			limit = maxUnsignedRequestSize
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			http.Error(w, "sealed request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		if !unsigned && !backendauth.BodyMatches(r.Header, body) {
			http.Error(w, "backend signature rejected", http.StatusUnauthorized)
			return
		}
		var request channel.Request
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, "malformed sealed request", http.StatusBadRequest)
			return
		}
		plaintext, replyKey, err := keys.Open(request)
		if err != nil {
			http.Error(w, "sealed request does not open", http.StatusBadRequest)
			return
		}
		// Seal errors from the decrypted call because they may reveal its contents.
		result := calls.handle(r.Context(), caller{Caller: signer, request: request.Encapsulation}, plaintext)
		answer, err := json.Marshal(result)
		if err != nil {
			slog.Error("encode result", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		reply, err := replyKey.Seal(answer)
		if err != nil {
			slog.Error("seal reply", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if signer.Grant == backendauth.GrantSearch && result.Error != "" {
			w.Header().Set(backendauth.HeaderCallFailed, "1")
		}
		writeJSON(w, reply)
	}
}

type calls struct {
	sessions *sessions.Store
	relay    *relay.Relay
	apps     *apps.Store
	web      *web.Client
	outgoing chan struct{}
}

type caller struct {
	// Caller is empty when the backend did not sign the request.
	backendauth.Caller
	// request is the sealed request's encapsulation.
	request []byte
}

func (c calls) handle(ctx context.Context, from caller, plaintext []byte) Result {
	var call Call
	if err := json.Unmarshal(plaintext, &call); err != nil {
		return Result{Error: "malformed call"}
	}
	if call.Method == MethodPing {
		return Result{Value: "pong"}
	}
	// Provisioning uses the backend's own signature and runs outside account sessions.
	if call.Method == MethodApps {
		if !from.Backend {
			return Result{Error: "only the backend sets the apps"}
		}
		return c.setApps(call.Params)
	}
	if from.Account == "" {
		return Result{Error: "call needs a request signed by the backend for an account"}
	}
	if call.Method == MethodSession {
		return openSession(c.sessions, from.Account)
	}
	method, known := accountMethods[call.Method]
	if !known {
		return Result{Error: "unknown method"}
	}
	if method.grant != from.Grant {
		return Result{Error: "the backend did not allow this call"}
	}
	if err := c.sessions.Use(from.Account, call.Session, from.request); err != nil {
		return Result{Error: err.Error()}
	}
	release, err := c.takeOutgoingSlot(ctx)
	if err != nil {
		return Result{Error: err.Error()}
	}
	defer release()
	return method.run(ctx, c, call.Params)
}

func (c calls) takeOutgoingSlot(ctx context.Context) (release func(), err error) {
	wait := time.NewTimer(outgoingCallWait)
	defer wait.Stop()
	select {
	case c.outgoing <- struct{}{}:
		return func() { <-c.outgoing }, nil
	case <-ctx.Done():
		return nil, errBusy
	case <-wait.C:
		return nil, errBusy
	}
}

func handler[Params, Value any](call func(context.Context, calls, Params) (Value, error)) func(context.Context, calls, json.RawMessage) Result {
	return func(ctx context.Context, c calls, raw json.RawMessage) Result {
		var params Params
		if err := json.Unmarshal(raw, &params); err != nil {
			return Result{Error: "malformed params"}
		}
		value, err := call(ctx, c, params)
		if err != nil {
			return Result{Error: err.Error()}
		}
		return Result{Value: value}
	}
}

func openSession(store *sessions.Store, account string) Result {
	id, err := store.Open(account)
	if err != nil {
		slog.Error("open session", "error", err)
		return Result{Error: "internal error"}
	}
	return Result{Value: id}
}

func (c calls) setApps(raw json.RawMessage) Result {
	var config apps.Config
	if err := json.Unmarshal(raw, &config); err != nil {
		return Result{Error: "malformed params"}
	}
	if err := c.apps.Set(config); err != nil {
		return Result{Error: err.Error()}
	}
	c.web.SetSearchKey(config.SearchKey)
	return Result{Value: len(config.Apps)}
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write response", "error", err)
	}
}
