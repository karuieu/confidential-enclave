package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/verify"
)

// Policy is what a verifier expects of the enclave.
type Policy struct {
	Nonce []byte
	// Measurements are the launch measurements of the accepted builds. More
	// than one is normal: the provider's firmware is part of the measurement,
	// so a firmware update gives the same build a new value.
	Measurements [][]byte
	// AllowDev accepts unsigned dev evidence. Never set it for real traffic.
	AllowDev bool
	// SNP overrides the AMD roots, the certificate fetcher and the clock. Tests only.
	SNP *verify.Options
	// Firmware overrides the oldest firmware accepted per processor generation. Tests only.
	Firmware map[string]kds.TCBParts
}

// Verified is the part of the evidence a caller may rely on.
type Verified struct {
	Platform    string
	PublicKey   []byte
	Measurement []byte
}

func Verify(evidence Evidence, policy Policy) (Verified, error) {
	if len(policy.Nonce) != NonceSize {
		return Verified{}, fmt.Errorf("policy nonce must be %d bytes", NonceSize)
	}
	switch evidence.Platform {
	case PlatformSNP:
		return verifySNP(evidence.Document, policy)
	case PlatformDev:
		return verifyDev(evidence.Document, policy)
	default:
		return Verified{}, fmt.Errorf("unknown platform %q", evidence.Platform)
	}
}

func verifyDev(document []byte, policy Policy) (Verified, error) {
	if !policy.AllowDev {
		return Verified{}, errors.New("dev evidence is unsigned and not allowed")
	}
	var doc devDocument
	if err := json.Unmarshal(document, &doc); err != nil {
		return Verified{}, fmt.Errorf("decode dev document: %w", err)
	}
	if !bytes.Equal(doc.Nonce, policy.Nonce) {
		return Verified{}, errors.New("nonce mismatch")
	}
	return Verified{Platform: PlatformDev, PublicKey: doc.PublicKey}, nil
}
