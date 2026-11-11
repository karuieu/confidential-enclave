package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
)

func verifySNP(document []byte, policy Policy) (Verified, error) {
	var doc snpDocument
	if err := json.Unmarshal(document, &doc); err != nil {
		return Verified{}, fmt.Errorf("decode attestation document: %w", err)
	}
	attestation, err := abi.ReportCertsToProto(doc.Report)
	if err != nil {
		return Verified{}, fmt.Errorf("decode attestation report: %w", err)
	}
	options := policy.SNP
	if options == nil {
		options = verify.DefaultOptions()
	}
	// Checks the report signature and its chain up to the AMD root; a missing
	// chip certificate is fetched from AMD.
	if err := verify.SnpAttestation(attestation, options); err != nil {
		return Verified{}, fmt.Errorf("verify report signature: %w", err)
	}

	expected := reportData(policy.Nonce, doc.PublicKey)
	err = validate.SnpAttestation(attestation, &validate.Options{
		ReportData: expected[:],
		// Everything left false is refused, most of all Debug: the host can
		// read the memory of a debug guest.
		GuestPolicy:               abi.SnpPolicy{SMT: true},
		PermitProvisionalFirmware: true,
	})
	if err != nil {
		return Verified{}, fmt.Errorf("validate report: %w", err)
	}

	measurement := attestation.GetReport().GetMeasurement()
	if err := policy.checkMeasurement(measurement); err != nil {
		return Verified{}, err
	}
	return Verified{Platform: PlatformSNP, PublicKey: doc.PublicKey, Measurement: measurement}, nil
}

func (p Policy) checkMeasurement(got []byte) error {
	if len(p.Measurements) == 0 {
		return errors.New("policy lists no expected measurements")
	}
	for _, want := range p.Measurements {
		if bytes.Equal(got, want) {
			return nil
		}
	}
	return fmt.Errorf("measurement %x is not in the policy", got)
}
