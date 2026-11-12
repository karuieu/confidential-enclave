package attest

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/kds"
	sevtest "github.com/google/go-sev-guest/testing"
	testclient "github.com/google/go-sev-guest/testing/client"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
)

// Offsets in the report, from the SEV-SNP firmware ABI specification.
const (
	reportPolicyOffset      = 0x08
	reportMeasurementOffset = 0x90
)

// The fake chip reports firmware levels of zero and no processor generation.
const testGeneration = "Milan"

var (
	testNow         = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	testNonce       = bytes.Repeat([]byte{0x22}, NonceSize)
	testPublicKey   = bytes.Repeat([]byte{0x11}, 32)
	testMeasurement = bytes.Repeat([]byte{0x33}, abi.MeasurementSize)
)

// fakeChip stands in for the AMD secure processor and for AMD's certificates.
type fakeChip struct {
	snp      *SNP
	goodRoot *verify.Options
	badRoot  *verify.Options
}

func newFakeChip(t *testing.T, guestPolicy abi.SnpPolicy) fakeChip {
	t.Helper()
	trust.ClearProductCertCache()
	data := reportData(testNonce, testPublicKey)
	report := sevtest.CreateRawReport(&sevtest.TestReportOptions{ReportData: data[:]})
	binary.LittleEndian.PutUint64(report[reportPolicyOffset:], abi.SnpPolicyToBytes(guestPolicy))
	copy(report[reportMeasurementOffset:], testMeasurement)

	device := &sevtest.DeviceOptions{Now: testNow}
	quotes, goodRoots, badRoots, kds := testclient.GetSevQuoteProvider(
		[]sevtest.TestCase{{Input: data, Output: report}}, device, t)
	options := func(roots map[string][]*trust.AMDRootCerts) *verify.Options {
		return &verify.Options{TrustedRoots: roots, Getter: kds, Now: testNow, Product: device.Product}
	}
	return fakeChip{snp: &SNP{quotes: quotes}, goodRoot: options(goodRoots), badRoot: options(badRoots)}
}

func (c fakeChip) attest(t *testing.T) Evidence {
	t.Helper()
	evidence, err := c.snp.Attest(testNonce, testPublicKey)
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	return evidence
}

func (c fakeChip) policy() Policy {
	return Policy{
		Nonce:        testNonce,
		Measurements: [][]byte{testMeasurement},
		SNP:          c.goodRoot,
		Firmware:     map[string]kds.TCBParts{testGeneration: {}},
	}
}

func wantRejected(t *testing.T, evidence Evidence, policy Policy, reason string) {
	t.Helper()
	_, err := Verify(evidence, policy)
	if err == nil {
		t.Fatal("accepted")
	}
	if !strings.Contains(err.Error(), reason) {
		t.Errorf("error = %q, want it to mention %q", err, reason)
	}
}

func TestSNPBindsKeyToMeasurement(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})

	verified, err := Verify(chip.attest(t), chip.policy())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !bytes.Equal(verified.PublicKey, testPublicKey) {
		t.Errorf("public key = %x, want %x", verified.PublicKey, testPublicKey)
	}
	if !bytes.Equal(verified.Measurement, testMeasurement) {
		t.Errorf("measurement = %x, want %x", verified.Measurement, testMeasurement)
	}
}

func TestSNPAcceptsAnyListedMeasurement(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.Measurements = [][]byte{make([]byte, abi.MeasurementSize), testMeasurement}

	if _, err := Verify(chip.attest(t), policy); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestSNPRejectsStaleNonce(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.Nonce = bytes.Repeat([]byte{0x44}, NonceSize)

	wantRejected(t, chip.attest(t), policy, "REPORT_DATA")
}

func TestSNPRejectsSwappedPublicKey(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	evidence := chip.attest(t)
	var doc snpDocument
	if err := json.Unmarshal(evidence.Document, &doc); err != nil {
		t.Fatal(err)
	}
	doc.PublicKey = bytes.Repeat([]byte{0x55}, 32)
	evidence.Document, _ = json.Marshal(doc)

	wantRejected(t, evidence, chip.policy(), "REPORT_DATA")
}

func TestSNPRejectsUnlistedMeasurement(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.Measurements = [][]byte{make([]byte, abi.MeasurementSize)}

	wantRejected(t, chip.attest(t), policy, "not in the policy")
}

func TestSNPRequiresMeasurements(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.Measurements = nil

	wantRejected(t, chip.attest(t), policy, "no expected measurements")
}

func TestSNPRejectsDebugGuest(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true, Debug: true})

	wantRejected(t, chip.attest(t), chip.policy(), "debug")
}

func TestSNPRejectsUntrustedRoot(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.SNP = chip.badRoot

	wantRejected(t, chip.attest(t), policy, "verify report signature")
}

func TestSNPRejectsTamperedReport(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	evidence := chip.attest(t)
	var doc snpDocument
	if err := json.Unmarshal(evidence.Document, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Report[reportMeasurementOffset] ^= 0xff
	evidence.Document, _ = json.Marshal(doc)

	wantRejected(t, evidence, chip.policy(), "verify report signature")
}

func TestSNPRejectsOldFirmware(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.Firmware = map[string]kds.TCBParts{testGeneration: {SnpSpl: 1}}

	wantRejected(t, chip.attest(t), policy, "TCB")
}

func TestSNPRejectsGenerationWithoutFirmwareMinimum(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	policy := chip.policy()
	policy.Firmware = map[string]kds.TCBParts{"Turin": {}}

	wantRejected(t, chip.attest(t), policy, "no firmware minimum")
}

// reportOnly is a host that hands out reports without a certificate table.
type reportOnly struct{ client.QuoteProvider }

func (q reportOnly) GetRawQuote(reportData [64]byte) ([]byte, error) {
	quote, err := q.QuoteProvider.GetRawQuote(reportData)
	if err != nil {
		return nil, err
	}
	return quote[:abi.ReportSize], nil
}

func chipCertOf(t *testing.T, evidence Evidence) []byte {
	t.Helper()
	var doc snpDocument
	if err := json.Unmarshal(evidence.Document, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.ChipCert
}

func TestEvidenceCarriesTheHostsChipCertificate(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	if len(chipCertOf(t, chip.attest(t))) == 0 {
		t.Error("evidence carries no chip certificate")
	}
}

func TestChipCertificateComesFromAMDWhenTheHostHasNone(t *testing.T) {
	chip := newFakeChip(t, abi.SnpPolicy{SMT: true})
	hostCert := chipCertOf(t, chip.attest(t))
	fetched := make(chan string, 1)
	chip.snp.quotes = reportOnly{chip.snp.quotes}
	chip.snp.chipCerts.get = func(url string) ([]byte, error) {
		fetched <- url
		return hostCert, nil
	}

	if cert := chipCertOf(t, chip.attest(t)); cert != nil {
		t.Fatal("attestation waited for AMD")
	}
	if url := <-fetched; !strings.HasPrefix(url, "https://kdsintf.amd.com/vcek/v1/"+testGeneration+"/") {
		t.Errorf("fetched %q", url)
	}
	evidence := chip.attest(t)
	for len(chipCertOf(t, evidence)) == 0 {
		time.Sleep(time.Millisecond)
		evidence = chip.attest(t)
	}
	// The verifier needs nothing from AMD once the evidence carries it.
	policy := chip.policy()
	policy.SNP.Getter = nil
	if _, err := Verify(evidence, policy); err != nil {
		t.Errorf("Verify: %v", err)
	}
}
