// Package server is the enclave's HTTP surface.
package server

import (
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
)

// Every report is a request to the secure processor, which the host answers
// slowly on purpose. The limit keeps a flood from queueing up behind it.
const (
	attestationsPerSecond = 5
	attestationBurst      = 10
)

const maxSealedRequestSize = 64 << 10

const (
	// MethodPing lets a caller prove that the enclave holds the attested key.
	MethodPing = "ping"
	// MethodProvision hands the enclave one of an account's feature keys.
	MethodProvision = "provision"
	// MethodProvisioned asks whether the enclave still holds a key, which it
	// does not after a restart.
	MethodProvisioned = "provisioned"
)

// Call is the plaintext of a sealed request.
type Call struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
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
	mux.Handle("POST /channel", channelHandler(key, backendKey, keys.NewStore()))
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

func channelHandler(key *ecdh.PrivateKey, backendKey ed25519.PublicKey, store *keys.Store) http.HandlerFunc {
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
		answer, err := json.Marshal(handle(store, account, plaintext))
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

// handle answers a call. account is empty when the backend did not sign the
// request; then only ping is answered, so that anyone can check the enclave.
func handle(store *keys.Store, account string, plaintext []byte) Result {
	var call Call
	if err := json.Unmarshal(plaintext, &call); err != nil {
		return Result{Error: "malformed call"}
	}
	if call.Method == MethodPing {
		return Result{Value: "pong"}
	}
	if account == "" {
		return Result{Error: "call needs a request signed by the backend"}
	}
	switch call.Method {
	case MethodProvision:
		return provision(store, account, call.Params)
	case MethodProvisioned:
		return provisioned(store, account, call.Params)
	default:
		return Result{Error: "unknown method"}
	}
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

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write response", "error", err)
	}
}
