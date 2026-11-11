// Package server is the enclave's HTTP surface.
package server

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"

	"golang.org/x/time/rate"

	"karui/enclave/internal/attest"
)

// Every report is a request to the secure processor, which the host answers
// slowly on purpose. The limit keeps a flood from queueing up behind it.
const (
	attestationsPerSecond = 5
	attestationBurst      = 10
)

func New(attester attest.Attester, publicKey []byte) http.Handler {
	limiter := rate.NewLimiter(attestationsPerSecond, attestationBurst)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /attestation", func(w http.ResponseWriter, r *http.Request) {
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
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(evidence); err != nil {
			slog.Error("write attestation", "error", err)
		}
	})
	return mux
}
