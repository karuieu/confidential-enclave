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

	"karui/enclave/internal/attest"
	"karui/enclave/internal/backendauth"
	"karui/enclave/internal/channel"
	"karui/enclave/internal/keys"
	"karui/enclave/internal/relay"
	"karui/enclave/internal/sessions"
)

// Every report is a request to the secure processor, which the host answers
// slowly on purpose. The limit keeps a flood from queueing up behind it.
const (
	attestationsPerSecond = 5
	attestationBurst      = 10
)

// A sealed request can carry a connector call with a document in it.
const maxSealedRequestSize = 1 << 20

const (
	// MethodPing lets a caller prove that the enclave holds the attested key.
	MethodPing = "ping"
	// MethodSession opens the session every call below has to name; the
	// value is its ID.
	MethodSession = "session"
	// MethodProvision hands the enclave one of an account's feature keys.
	MethodProvision = "provision"
	// MethodProvisioned asks whether the enclave still holds a key, which it
	// does not after a restart.
	MethodProvisioned = "provisioned"
	// MethodRelay sends a connector's request to its server; the params are
	// a relay.Request and the value a relay.Response.
	MethodRelay = "relay"
)

// Call is the plaintext of a sealed request.
type Call struct {
	Method string `json:"method"`
	// Session is the ID a session call returned. Only ping and session
	// are answered without one.
	Session string          `json:"session,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type ProvisionParams struct {
	Purpose string `json:"purpose"`
	Key     []byte `json:"key"`
}

type ProvisionedParams struct {
	Purpose string `json:"purpose"`
	KeyID   string `json:"key_id"`
}

// Result is the plaintext of a sealed reply. Exactly one field is set.
type Result struct {
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// New serves the enclave. backendKey is the Karui backend's signing key:
// calls that touch an account's keys are answered only when the backend
// vouches for the account.
func New(attester attest.Attester, key *ecdh.PrivateKey, backendKey ed25519.PublicKey) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /attestation", attestationHandler(attester, key.PublicKey().Bytes()))
	calls := calls{store: keys.NewStore(), sessions: sessions.NewStore(), relay: relay.New(relay.IsPublicHTTPS)}
	mux.Handle("POST /channel", channelHandler(key, backendKey, calls))
	return mux
}

func attestationHandler(attester attest.Attester, publicKey []byte) http.HandlerFunc {
	limiter := rate.NewLimiter(attestationsPerSecond, attestationBurst)
	return func(w http.ResponseWriter, r *http.Request) {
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

func channelHandler(key *ecdh.PrivateKey, backendKey ed25519.PublicKey, calls calls) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSealedRequestSize))
		if err != nil {
			http.Error(w, "sealed request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		account, err := backendauth.Account(backendKey, r.Header, body, time.Now())
		if err != nil && !errors.Is(err, backendauth.ErrUnsigned) {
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
		answer, err := json.Marshal(calls.handle(r.Context(), caller{account: account, request: request.Encapsulation}, plaintext))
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
		writeJSON(w, reply)
	}
}

// calls is what the sealed calls work with.
type calls struct {
	store    *keys.Store
	sessions *sessions.Store
	relay    *relay.Relay
}

// caller is who sent a sealed request and which request it is.
type caller struct {
	// account is empty when the backend did not sign the request.
	account string
	// request is the sealed request's one-time public key.
	request []byte
}

// handle answers a call. Without the backend's signature only ping is
// answered, so that anyone can check the enclave and nobody else can send
// requests through it. Every other call but session runs once: the backend
// and the link to it can send a sealed request again.
func (c calls) handle(ctx context.Context, from caller, plaintext []byte) Result {
	var call Call
	if err := json.Unmarshal(plaintext, &call); err != nil {
		return Result{Error: "malformed call"}
	}
	if call.Method == MethodPing {
		return Result{Value: "pong"}
	}
	if from.account == "" {
		return Result{Error: "call needs a request signed by the backend"}
	}
	if call.Method == MethodSession {
		return openSession(c.sessions, from.account)
	}
	if err := c.sessions.Use(from.account, call.Session, from.request); err != nil {
		return Result{Error: err.Error()}
	}
	switch call.Method {
	case MethodProvision:
		return provision(c.store, from.account, call.Params)
	case MethodProvisioned:
		return provisioned(c.store, from.account, call.Params)
	case MethodRelay:
		return c.forward(ctx, call.Params)
	default:
		return Result{Error: "unknown method"}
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

func provision(store *keys.Store, account string, raw json.RawMessage) Result {
	var params ProvisionParams
	if err := json.Unmarshal(raw, &params); err != nil {
		return Result{Error: "malformed params"}
	}
	id, err := store.Put(account, params.Purpose, params.Key)
	if err != nil {
		return Result{Error: err.Error()}
	}
	return Result{Value: id}
}

func provisioned(store *keys.Store, account string, raw json.RawMessage) Result {
	var params ProvisionedParams
	if err := json.Unmarshal(raw, &params); err != nil {
		return Result{Error: "malformed params"}
	}
	key, ok := store.Key(account, params.Purpose)
	return Result{Value: ok && keys.ID(params.Purpose, key) == params.KeyID}
}

func (c calls) forward(ctx context.Context, raw json.RawMessage) Result {
	var request relay.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		return Result{Error: "malformed params"}
	}
	response, err := c.relay.Forward(ctx, request)
	if err != nil {
		return Result{Error: err.Error()}
	}
	return Result{Value: response}
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write response", "error", err)
	}
}
