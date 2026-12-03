package attest

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
)

// minimumFirmware uses SNP and microcode levels from AMD-SB-3034 and AMD-SB-3027.
// AMD specifies no bootloader minimum in those bulletins, so the bootloader level comes from VPSBG hosts.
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
	options := verify.DefaultOptions()
	if policy.SNP != nil {
		*options = *policy.SNP
	} else {
		options.CheckRevocations = true
	}
	if chain := attestation.GetCertificateChain(); len(chain.GetVcekCert()) == 0 && len(doc.ChipCert) > 0 {
		chain.VcekCert = doc.ChipCert
		// The supplied VCEK and pinned roots suffice for certificate verification.
		options.DisableCertFetching = true
	}
	if err := verify.SnpAttestation(attestation, options); err != nil {
		return Verified{}, fmt.Errorf("verify report signature: %w", err)
	}

	firmware, err := policy.minimumFirmware(attestation)
	if err != nil {
		return Verified{}, err
	}
	expected := reportData(policy.Nonce, doc.PublicKey)
	err = validate.SnpAttestation(attestation, &validate.Options{
		ReportData:       expected[:],
		MinimumTCB:       firmware,
		MinimumLaunchTCB: firmware,
		// Debug guests let the host read guest memory.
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

func (p Policy) minimumFirmware(attestation *spb.Attestation) (kds.TCBParts, error) {
	minimums := p.Firmware
	if minimums == nil {
		minimums = minimumFirmware
	}
	generation, err := generationOf(attestation)
	if err != nil {
		return kds.TCBParts{}, err
	}
	minimum, ok := minimums[generation]
	if !ok {
		return kds.TCBParts{}, fmt.Errorf("no firmware minimum is set for processor generation %q", generation)
	}
	return minimum, nil
}

// For reports before firmware 1.55, generationOf uses the verified chip certificate.
func generationOf(attestation *spb.Attestation) (string, error) {
	if fms := attestation.GetReport().GetCpuid1EaxFms(); fms != 0 {
		return kds.ProductLineFromFms(fms), nil
	}
	cert, err := x509.ParseCertificate(attestation.GetCertificateChain().GetVcekCert())
	if err != nil {
		return "", fmt.Errorf("read chip certificate: %w", err)
	}
	extensions, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		return "", fmt.Errorf("read chip certificate: %w", err)
	}
	product, err := kds.ParseProductName(extensions.ProductName, abi.VcekReportSigner)
	if err != nil {
		return "", err
	}
	return kds.ProductLine(product), nil
}
