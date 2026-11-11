// Package attest produces and verifies the evidence that ties the enclave's
// public key to the code it runs.
package attest

const (
	PlatformSNP = "sev-snp"
	PlatformDev = "dev"
)

// NonceSize is fixed so a verifier cannot be handed a short, guessable nonce.
const NonceSize = 32

// Evidence is what the enclave hands to a verifier.
type Evidence struct {
	Platform string `json:"platform"`
	Document []byte `json:"document"`
}

type Attester interface {
	Attest(nonce, publicKey []byte) (Evidence, error)
}
