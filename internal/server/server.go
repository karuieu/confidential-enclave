// Package server is the enclave's HTTP surface.
package server

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"

	"karui/enclave/internal/attest"
)

func New(attester attest.Attester, publicKey []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /attestation", func(w http.ResponseWriter, r *http.Request) {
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
