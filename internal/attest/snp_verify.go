package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
)

// minimumFirmware is the oldest processor firmware accepted, by generation.
// Older firmware has known ways for the host to read or alter guest memory.
// SNP and microcode levels are the ones AMD-SB-3034 and AMD-SB-3027 ask for;
// AMD names no bootloader level, so that one is what VPSBG's hosts report.
// A generation without an entry is refused until its levels are known.
var minimumFirmware = map[string]kds.TCBParts{
	"Milan": {BlSpl: 4, SnpSpl: 0x1D, UcodeSpl: 0xDE},
}

func verifySNP(document []byte, policy Policy) (Verified, error) {
	var doc snpDocument
	if err := json.Unmarshal(document, &doc); err != nil {
		return Verified{}, fmt.Errorf("decode attestation document: %w", err)
	}
	attestation, err := abi.ReportCertsToProto(doc.Report)
	if err != nil {
		return Verified{}, fmt.Errorf("decode attestation report: %w", err)
	}
	if chain := attestation.GetCertificateChain(); len(chain.GetVcekCert()) == 0 {
		chain.VcekCert = doc.ChipCert
	}
	options := policy.SNP
	if options == nil {
		options = verify.DefaultOptions()
		// Refuses a chip key or signing key that AMD has revoked.
		options.CheckRevocations = true
	}
	// Checks the report signature and its chain up to the AMD root; a chip
	// certificate the evidence does not carry is fetched from AMD.
	if err := verify.SnpAttestation(attestation, options); err != nil {
		return Verified{}, fmt.Errorf("verify report signature: %w", err)
	}

	firmware, err := policy.minimumFirmware(attestation.GetReport(), options)
	if err != nil {
		return Verified{}, err
	}
	expected := reportData(policy.Nonce, doc.PublicKey)
	err = validate.SnpAttestation(attestation, &validate.Options{
		ReportData:       expected[:],
		MinimumTCB:       firmware,
		MinimumLaunchTCB: firmware,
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

func (p Policy) minimumFirmware(report *spb.Report, options *verify.Options) (kds.TCBParts, error) {
	minimums := p.Firmware
	if minimums == nil {
		minimums = minimumFirmware
	}
	// Reports from before firmware 1.55 do not name the processor; then the
	// generation is the one the certificate chain was checked against.
	generation := kds.ProductLine(options.Product)
	if fms := report.GetCpuid1EaxFms(); fms != 0 {
		generation = kds.ProductLineFromFms(fms)
	}
	minimum, ok := minimums[generation]
	if !ok {
		return kds.TCBParts{}, fmt.Errorf("no firmware minimum is set for processor generation %q", generation)
	}
	return minimum, nil
}
