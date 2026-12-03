package attest

import (
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/verify/trust"
)

const reportDataDomain = "karui-enclave-attestation-v1\x00"

// snpDocument carries the public key separately from the report's 64-byte digest.
type snpDocument struct {
	// Report is the signed report followed by the host's certificate table.
	Report    []byte `json:"report"`
	PublicKey []byte `json:"public_key"`
	// ChipCert is the AMD-signed VCEK in DER form, for browsers that cannot fetch it from AMD.
	// It is omitted until available.
	ChipCert []byte `json:"chip_cert,omitempty"`
}

// SNP asks the AMD secure processor for signed attestation reports.
type SNP struct {
	quotes    client.QuoteProvider
	chipCerts chipCerts
}

func OpenSNP() (*SNP, error) {
	quotes, err := client.GetQuoteProvider()
	if err != nil {
		return nil, fmt.Errorf("open sev-guest: %w", err)
	}
	// AMD limits how often its server answers, so the getter retries slowly.
	return &SNP{quotes: quotes, chipCerts: chipCerts{get: trust.DefaultHTTPSGetter().Get}}, nil
}

func (s *SNP) Attest(nonce, publicKey []byte) (Evidence, error) {
	report, err := s.quotes.GetRawQuote(reportData(nonce, publicKey))
	if err != nil {
		return Evidence{}, fmt.Errorf("request attestation report: %w", err)
	}
	document, err := json.Marshal(snpDocument{Report: report, PublicKey: publicKey, ChipCert: s.chipCert(report)})
	if err != nil {
		return Evidence{}, fmt.Errorf("encode attestation document: %w", err)
	}
	return Evidence{Platform: PlatformSNP, Document: document}, nil
}

func (s *SNP) chipCert(rawReport []byte) []byte {
	attestation, err := abi.ReportCertsToProto(rawReport)
	if err != nil {
		slog.Error("read own attestation report", "error", err)
		return nil
	}
	if cert := attestation.GetCertificateChain().GetVcekCert(); len(cert) > 0 {
		return cert
	}
	report := attestation.GetReport()
	// Reports from before firmware 1.55 do not name the processor.
	generation := kds.DefaultProductLine()
	if fms := report.GetCpuid1EaxFms(); fms != 0 {
		generation = kds.ProductLineFromFms(fms)
	}
	return s.chipCerts.at(kds.VCEKCertURL(generation, report.GetChipId(), kds.TCBVersion(report.GetReportedTcb())))
}

// chipCerts caches one certificate, keyed by its firmware-specific AMD URL.
type chipCerts struct {
	mu       sync.Mutex
	url      string
	cert     []byte
	fetching bool
	get      func(url string) ([]byte, error)
}

// at returns nil while fetching the certificate so attestation can proceed.
func (c *chipCerts) at(url string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.url == url {
		return c.cert
	}
	if !c.fetching {
		c.fetching = true
		go c.fetch(url)
	}
	return nil
}

func (c *chipCerts) fetch(url string) {
	cert, err := c.get(url)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetching = false
	if err != nil {
		slog.Error("fetch chip certificate from AMD", "error", err)
		return
	}
	c.url, c.cert = url, cert
}

// The fixed nonce size makes the boundary between the nonce and public key unambiguous.
func reportData(nonce, publicKey []byte) [sha512.Size]byte {
	hash := sha512.New()
	hash.Write([]byte(reportDataDomain))
	hash.Write(nonce)
	hash.Write(publicKey)
	return [sha512.Size]byte(hash.Sum(nil))
}
