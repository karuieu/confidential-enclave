package attest

import (
	"encoding/json"
	"fmt"
)

// Dev produces unsigned evidence for running outside an enclave. It proves
// nothing; Verify rejects it unless the policy explicitly allows it.
type Dev struct{}

type devDocument struct {
	Nonce     []byte `json:"nonce"`
	PublicKey []byte `json:"public_key"`
}

func (Dev) Attest(nonce, publicKey []byte) (Evidence, error) {
	document, err := json.Marshal(devDocument{Nonce: nonce, PublicKey: publicKey})
	if err != nil {
		return Evidence{}, fmt.Errorf("encode dev document: %w", err)
	}
	return Evidence{Platform: PlatformDev, Document: document}, nil
}
