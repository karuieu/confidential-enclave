package attest

import (
	"crypto/sha512"
	"encoding/json"
	"fmt"

	"github.com/google/go-sev-guest/client"
)

const reportDataDomain = "karui-enclave-attestation-v1\x00"

// snpDocument carries the public key next to the report because the report
// only has room for a 64-byte digest.
type snpDocument struct {
	// Report is the signed report followed by the host's certificate table.
	Report    []byte `json:"report"`
	PublicKey []byte `json:"public_key"`
}

// SNP asks the AMD secure processor for signed attestation reports.
type SNP struct {
	quotes client.QuoteProvider
}

func OpenSNP() (*SNP, error) {
	quotes, err := client.GetQuoteProvider()
	if err != nil {
		return nil, fmt.Errorf("open sev-guest: %w", err)
	}
	return &SNP{quotes: quotes}, nil
}

func (s *SNP) Attest(nonce, publicKey []byte) (Evidence, error) {
	report, err := s.quotes.GetRawQuote(reportData(nonce, publicKey))
	if err != nil {
		return Evidence{}, fmt.Errorf("request attestation report: %w", err)
	}
	document, err := json.Marshal(snpDocument{Report: report, PublicKey: publicKey})
	if err != nil {
		return Evidence{}, fmt.Errorf("encode attestation document: %w", err)
	}
	return Evidence{Platform: PlatformSNP, Document: document}, nil
}

// reportData is what the signed report commits to. The nonce has a fixed
// size, so the split between nonce and key is unambiguous.
func reportData(nonce, publicKey []byte) [sha512.Size]byte {
	hash := sha512.New()
	hash.Write([]byte(reportDataDomain))
	hash.Write(nonce)
	hash.Write(publicKey)
	return [sha512.Size]byte(hash.Sum(nil))
}
