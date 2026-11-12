package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	sevtest "github.com/google/go-sev-guest/testing"
	testclient "github.com/google/go-sev-guest/testing/client"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
)

// The app verifies evidence in the browser with its own code (karui-webclient,
// lib/enclave/karuiAttestation.ts). testdata/vectors.json holds evidence a
// fake chip signed, good and broken in every way either verifier guards
// against, with the verdict each case must get. This test holds the Go
// verifier to the file and the app's test holds the browser one to it, so the
// two cannot come to disagree.
//
//	go test ./internal/attest -run Vectors -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "write testdata/vectors.json anew")

const (
	vectorsPath = "testdata/vectors.json"

	reportReportedTCBOffset = 0x180
	reportProcessorOffset   = 0x188
	reportChipIDOffset      = 0x1A0
)

// Family and model as CPUID gives them, from AMD's key distribution
// specification.
const (
	zen3Family = 0x19
	milanModel = 0x01
	genoaModel = 0x11
)

type vectorFile struct {
	// Now is when the evidence is checked, in Unix seconds.
	Now int64 `json:"now"`
	// ARK and ASK are the fake AMD root and intermediate certificates (DER).
	ARK   []byte       `json:"ark"`
	ASK   []byte       `json:"ask"`
	Cases []vectorCase `json:"cases"`
}

type vectorCase struct {
	Name     string   `json:"name"`
	Accept   bool     `json:"accept"`
	Evidence Evidence `json:"evidence"`
	Nonce    []byte   `json:"nonce"`
	// Measurements are the launch measurements the verifier accepts.
	Measurements [][]byte `json:"measurements"`
	// MinimumFirmware is the oldest firmware accepted, as the eight bytes of
	// a TCB version from bootloader to microcode.
	MinimumFirmware []byte `json:"minimum_firmware"`
	// CRL is AMD's revocation list as the verifier receives it (DER).
	CRL []byte `json:"crl"`
}

// authority is a fake AMD: the keys that sign chip certificates and
// revocation lists.
type authority struct {
	signer *sevtest.AmdSigner
}

func newAuthority(t *testing.T, keys *sevtest.AmdKeys) authority {
	t.Helper()
	builder := &sevtest.AmdSignerBuilder{
		Keys:             keys,
		ProductName:      sevtest.GetProductName(),
		ArkCreationTime:  testNow,
		AskCreationTime:  testNow,
		AsvkCreationTime: testNow,
		VcekCreationTime: testNow,
	}
	signer, err := builder.TestOnlyCertChain()
	if err != nil {
		t.Fatal(err)
	}
	return authority{signer: signer}
}

func newKeys(t *testing.T) *sevtest.AmdKeys {
	t.Helper()
	rsaKey := func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	chipKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	return &sevtest.AmdKeys{Ark: rsaKey(), Ask: rsaKey(), Asvk: rsaKey(), Vcek: chipKey(), Vlek: chipKey()}
}

func (a authority) revocationList(t *testing.T, revoked ...*x509.Certificate) []byte {
	t.Helper()
	list := &x509.RevocationList{
		Number:             big.NewInt(1),
		ThisUpdate:         testNow.Add(-time.Hour),
		NextUpdate:         testNow.Add(30 * 24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	for _, cert := range revoked {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: testNow.Add(-time.Hour)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, a.signer.Ark, a.signer.Keys.Ark)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// evidence is what an enclave on this authority's chip hands out. alter
// changes the report before the chip signs it.
func (a authority) evidence(t *testing.T, alter func(report []byte)) Evidence {
	t.Helper()
	data := reportData(testNonce, testPublicKey)
	report := sevtest.CreateRawReport(&sevtest.TestReportOptions{ReportData: data[:]})
	binary.LittleEndian.PutUint64(report[reportPolicyOffset:], abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true}))
	copy(report[reportMeasurementOffset:], testMeasurement)
	if alter != nil {
		alter(report[:])
	}
	quotes, _, _, _ := testclient.GetSevQuoteProvider(
		[]sevtest.TestCase{{Input: data, Output: report}}, &sevtest.DeviceOptions{Now: testNow, Signer: a.signer}, t)
	evidence, err := (&SNP{quotes: quotes}).Attest(testNonce, testPublicKey)
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	return evidence
}

func editDocument(t *testing.T, evidence Evidence, edit func(*snpDocument)) Evidence {
	t.Helper()
	var doc snpDocument
	if err := json.Unmarshal(evidence.Document, &doc); err != nil {
		t.Fatal(err)
	}
	edit(&doc)
	document, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Evidence{Platform: evidence.Platform, Document: document}
}

func setPolicy(policy abi.SnpPolicy) func([]byte) {
	return func(report []byte) {
		binary.LittleEndian.PutUint64(report[reportPolicyOffset:], abi.SnpPolicyToBytes(policy))
	}
}

// nameProcessor makes the report a version 3 one, which carries the
// processor's family, model and stepping.
func nameProcessor(model byte) func([]byte) {
	return func(report []byte) {
		binary.LittleEndian.PutUint32(report, abi.ReportVersion3)
		copy(report[reportProcessorOffset:], []byte{zen3Family, model, 1})
	}
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	amd := newAuthority(t, sevtest.DefaultAmdKeys())
	stranger := newAuthority(t, newKeys(t))
	good := amd.evidence(t, nil)

	base := func(name string, accept bool, evidence Evidence) vectorCase {
		return vectorCase{
			Name: name, Accept: accept, Evidence: evidence,
			Nonce: testNonce, Measurements: [][]byte{testMeasurement},
			MinimumFirmware: make([]byte, 8), CRL: amd.revocationList(t),
		}
	}
	with := func(c vectorCase, change func(*vectorCase)) vectorCase {
		change(&c)
		return c
	}
	devEvidence, err := Dev{}.Attest(testNonce, testPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	return vectorFile{
		Now: testNow.Unix(),
		ARK: amd.signer.Ark.Raw,
		ASK: amd.signer.Ask.Raw,
		Cases: []vectorCase{
			base("evidence of the measured enclave", true, good),
			base("report without the host's certificate table", true, editDocument(t, good, func(doc *snpDocument) {
				doc.Report = doc.Report[:abi.ReportSize]
			})),
			base("report that names its processor", true, amd.evidence(t, nameProcessor(milanModel))),
			base("report that names a processor without roots", false, amd.evidence(t, nameProcessor(genoaModel))),
			with(base("one of several listed measurements", true, good), func(c *vectorCase) {
				c.Measurements = [][]byte{make([]byte, abi.MeasurementSize), testMeasurement}
			}),
			with(base("nonce of another request", false, good), func(c *vectorCase) {
				c.Nonce = make([]byte, NonceSize)
			}),
			base("public key swapped", false, editDocument(t, good, func(doc *snpDocument) {
				doc.PublicKey = make([]byte, len(testPublicKey))
			})),
			with(base("measurement not listed", false, good), func(c *vectorCase) {
				c.Measurements = [][]byte{make([]byte, abi.MeasurementSize)}
			}),
			with(base("no measurements listed", false, good), func(c *vectorCase) {
				c.Measurements = [][]byte{}
			}),
			base("guest that can be debugged", false, amd.evidence(t, setPolicy(abi.SnpPolicy{SMT: true, Debug: true}))),
			base("guest with a migration agent", false, amd.evidence(t, setPolicy(abi.SnpPolicy{SMT: true, MigrateMA: true}))),
			base("report changed after signing", false, editDocument(t, good, func(doc *snpDocument) {
				doc.Report[reportMeasurementOffset] ^= 0xff
			})),
			base("signature changed", false, editDocument(t, good, func(doc *snpDocument) {
				doc.Report[abi.ReportSize-abi.SignatureSize] ^= 0xff
			})),
			base("chip certified by another authority", false, stranger.evidence(t, nil)),
			base("chip certificate of another chip", false, editDocument(t, good, func(doc *snpDocument) {
				doc.Report = doc.Report[:abi.ReportSize]
				doc.ChipCert = stranger.signer.Vcek.Raw
			})),
			base("no chip certificate", false, editDocument(t, good, func(doc *snpDocument) {
				doc.Report = doc.Report[:abi.ReportSize]
				doc.ChipCert = nil
			})),
			with(base("firmware older than the minimum", false, good), func(c *vectorCase) {
				c.MinimumFirmware[6] = 1 // SNP level
			}),
			base("firmware level the certificate does not cover", false, amd.evidence(t, func(report []byte) {
				report[reportReportedTCBOffset+6] = 1
			})),
			base("chip ID the certificate does not name", false, amd.evidence(t, func(report []byte) {
				report[reportChipIDOffset] = 1
			})),
			with(base("intermediate key revoked", false, good), func(c *vectorCase) {
				c.CRL = amd.revocationList(t, amd.signer.Ask)
			}),
			with(base("revocation list of another authority", false, good), func(c *vectorCase) {
				c.CRL = stranger.revocationList(t)
			}),
			with(base("no revocation list", false, good), func(c *vectorCase) {
				c.CRL = nil
			}),
			base("unsigned dev evidence", false, devEvidence),
			base("unknown platform", false, Evidence{Platform: "tdx", Document: good.Document}),
		},
	}
}

// crlOnly is the verifier's way to AMD: it serves the case's revocation list
// and nothing else, as the app has no way to fetch a chip certificate.
type crlOnly struct{ crl []byte }

func (g crlOnly) Get(url string) ([]byte, error) {
	if url != kds.CrlLinkByRole(testGeneration, "ARK") || g.crl == nil {
		return nil, errors.New("not served")
	}
	return g.crl, nil
}

func (f vectorFile) policy(t *testing.T, c vectorCase) Policy {
	t.Helper()
	ark, err := x509.ParseCertificate(f.ARK)
	if err != nil {
		t.Fatal(err)
	}
	ask, err := x509.ParseCertificate(f.ASK)
	if err != nil {
		t.Fatal(err)
	}
	// Fresh roots for every case: the library keeps a fetched list on them.
	roots := map[string][]*trust.AMDRootCerts{testGeneration: {{
		Product: testGeneration, ProductLine: testGeneration,
		ProductCerts: &trust.ProductCerts{Ark: ark, Ask: ask},
	}}}
	minimum := kds.DecomposeTCBVersion(kds.TCBVersion(binary.LittleEndian.Uint64(c.MinimumFirmware)))
	return Policy{
		Nonce:        c.Nonce,
		Measurements: c.Measurements,
		Firmware:     map[string]kds.TCBParts{testGeneration: minimum},
		SNP: &verify.Options{
			TrustedRoots:     roots,
			Getter:           crlOnly{c.CRL},
			Now:              time.Unix(f.Now, 0),
			CheckRevocations: true,
		},
	}
}

func TestVectorsGetTheirVerdict(t *testing.T) {
	var vectors vectorFile
	if *updateVectors {
		vectors = buildVectors(t)
	} else {
		raw, err := os.ReadFile(vectorsPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &vectors); err != nil {
			t.Fatal(err)
		}
	}

	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			trust.ClearProductCertCache()
			verified, err := Verify(c.Evidence, vectors.policy(t, c))
			if accepted := err == nil; accepted != c.Accept {
				t.Fatalf("accepted = %v, want %v (%v)", accepted, c.Accept, err)
			}
			if c.Accept && string(verified.PublicKey) != string(testPublicKey) {
				t.Errorf("public key = %x", verified.PublicKey)
			}
			if err != nil {
				t.Log(err)
			}
		})
	}

	if *updateVectors && !t.Failed() {
		raw, err := json.MarshalIndent(vectors, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
