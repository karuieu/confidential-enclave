// Package server is the enclave's HTTP surface.
package server

import (
	"context"
	"crypto/ecdh"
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

// Every report is a request to the secure processor, which the host answers
// slowly on purpose. The limits keep a flood from queueing up behind it, and
// the backend has its own so that strangers cannot use up what users need.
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

var errBusy = errors.New("Karui's enclave is busy. Try again in a moment.")

const (
	// MethodPing lets a caller prove that the enclave holds the attested key.
	MethodPing = "ping"
	// MethodSession opens the session every call below has to name; the
	// value is its ID.
	MethodSession = "session"
	// MethodRelay sends a connector's request to its server; the params are
	// a relay.Request and the value a relay.Response.
	MethodRelay = "relay"
	// MethodToken trades a sign-in code or a refresh token for an app's
	// tokens; the params are an apps.TokenRequest and the value a
	// relay.Response.
	MethodToken = "token"
	// MethodSearch runs a web search; the params are a web.SearchRequest and
	// the value a web.SearchResponse.
	MethodSearch = "search"
	// MethodFetch reads a web page; the params are a web.FetchRequest and the
	// value a web.FetchResponse.
	MethodFetch = "fetch"
	// MethodImage reads the image of a page's card; the params are a
	// web.FetchRequest and the value a web.ImageResponse.
	MethodImage = "image"
	// MethodApps hands the enclave the secrets of Karui's registered apps and
	// the search provider's key; the params are an apps.Config. Only the
	// backend may call it.
	MethodApps = "apps"
)

// requiredGrant is what the backend has to have allowed for each account call.
var requiredGrant = map[string]backendauth.Grant{
	MethodRelay:  backendauth.GrantConnectors,
	MethodToken:  backendauth.GrantConnectors,
	MethodSearch: backendauth.GrantSearch,
	MethodFetch:  backendauth.GrantFetch,
	MethodImage:  backendauth.GrantFetch,
}

// Call is the plaintext of a sealed request.
type Call struct {
	Method string `json:"method"`
	// Session is the ID a session call returned. Only ping and session
	// are answered without one.
	Session string          `json:"session,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Result is the plaintext of a sealed reply. Exactly one field is set.
type Result struct {
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// New serves the enclave. backendKey is the Karui backend's signing key: calls
// for an account are answered only when the backend vouches for the account.
func New(attester attest.Attester, key *ecdh.PrivateKey, backendKey ed25519.PublicKey) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /attestation", attestationHandler(attester, key.PublicKey().Bytes(), backendKey))
	connectors := relay.New(relay.IsPublicHTTPS)
	calls := calls{
		sessions: sessions.NewStore(),
		relay:    connectors,
		apps:     apps.NewStore(connectors),
		web:      web.New(relay.IsPublicWeb),
		outgoing: make(chan struct{}, maxOutgoingCalls),
	}
	mux.Handle("POST /channel", channelHandler(key, backendKey, calls))
	return mux
}

func attestationHandler(attester attest.Attester, publicKey []byte, backendKey ed25519.PublicKey) http.HandlerFunc {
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
		evidence, err := attester.Attest(nonce, publicKey)
		if err != nil {
			slog.Error("attestation failed", "error", err)
			http.Error(w, "attestation unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, evidence)
	}
}

// The backend signs the nonce it asks about, so a signature taken from another
// request does not move a stranger to the backend's limit.
func signedByBackend(backendKey ed25519.PublicKey, r *http.Request) bool {
	signer, err := backendauth.Identify(backendKey, r.Header, time.Now())
	return err == nil && signer.Backend && backendauth.BodyMatches(r.Header, []byte(r.URL.Query().Get("nonce")))
}

func channelHandler(key *ecdh.PrivateKey, backendKey ed25519.PublicKey, calls calls) http.HandlerFunc {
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
		plaintext, replyKey, err := channel.Open(key, request)
		if err != nil {
			http.Error(w, "sealed request does not open", http.StatusBadRequest)
			return
		}
		// From here on the answer is sealed too: an error tells the caller
		// about its own request, and nobody else should learn it.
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

// calls is what the sealed calls work with.
type calls struct {
	sessions *sessions.Store
	relay    *relay.Relay
	apps     *apps.Store
	web      *web.Client
	outgoing chan struct{}
}

// caller is who sent a sealed request and which request it is.
type caller struct {
	// Caller is empty when the backend did not sign the request.
	backendauth.Caller
	// request is the sealed request's one-time public key.
	request []byte
}

// handle answers a call. Without the backend's signature only ping is
// answered, so that anyone can check the enclave and nobody else can send
// requests through it. Every other call but session runs once: the backend
// and the link to it can send a sealed request again. Any request signed for
// an account may open a session; the others need the grant of their kind.
func (c calls) handle(ctx context.Context, from caller, plaintext []byte) Result {
	var call Call
	if err := json.Unmarshal(plaintext, &call); err != nil {
		return Result{Error: "malformed call"}
	}
	if call.Method == MethodPing {
		return Result{Value: "pong"}
	}
	// The secrets are the backend's to hand over and nobody else's. Handing
	// them over twice changes nothing, so this call needs no session.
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
	grant, known := requiredGrant[call.Method]
	if !known {
		return Result{Error: "unknown method"}
	}
	if grant != from.Grant {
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
	switch call.Method {
	case MethodRelay:
		return run(call.Params, func(request relay.Request) (relay.Response, error) { return c.relay.Forward(ctx, request) })
	case MethodToken:
		return run(call.Params, func(request apps.TokenRequest) (relay.Response, error) { return c.apps.Exchange(ctx, request) })
	case MethodSearch:
		return run(call.Params, func(request web.SearchRequest) (web.SearchResponse, error) { return c.web.Search(ctx, request) })
	case MethodFetch:
		return run(call.Params, func(request web.FetchRequest) (web.FetchResponse, error) { return c.web.Fetch(ctx, request) })
	default:
		return run(call.Params, func(request web.FetchRequest) (web.ImageResponse, error) { return c.web.Image(ctx, request) })
	}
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

// run decodes a call's params and turns what it returns into the result.
func run[Params, Value any](raw json.RawMessage, call func(Params) (Value, error)) Result {
	var params Params
	if err := json.Unmarshal(raw, &params); err != nil {
		return Result{Error: "malformed params"}
	}
	value, err := call(params)
	if err != nil {
		return Result{Error: err.Error()}
	}
	return Result{Value: value}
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
