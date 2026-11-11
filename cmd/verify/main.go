// Command verify checks a running enclave against the measurements of a build.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/logger"

	"karui/enclave/internal/attest"
)

const (
	requestTimeout  = 15 * time.Second
	maxEvidenceSize = 64 << 10
)

func main() {
	url := flag.String("url", "", "base URL of the enclave, for example http://127.0.0.1:5000")
	measurements := flag.String("measurements", "", "measurements.json written by build/build.sh")
	insecureDev := flag.Bool("insecure-dev", false, "accept unsigned dev evidence (local runs only)")
	flag.Parse()
	// The attestation library warns through its own logger about things the
	// verifier already handles, such as fetching a certificate the host left out.
	logger.Init("", false, false, io.Discard)

	verified, err := run(*url, *measurements, *insecureDev)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
	printVerified(verified)
}

func run(url, measurementsPath string, insecureDev bool) (attest.Verified, error) {
	if url == "" {
		return attest.Verified{}, errors.New("-url is required")
	}
	policy := attest.Policy{Nonce: make([]byte, attest.NonceSize), AllowDev: insecureDev}
	if _, err := rand.Read(policy.Nonce); err != nil {
		return attest.Verified{}, fmt.Errorf("generate nonce: %w", err)
	}
	if measurementsPath != "" {
		measurements, err := readMeasurements(measurementsPath)
		if err != nil {
			return attest.Verified{}, err
		}
		policy.Measurements = measurements
	}
	evidence, err := fetchEvidence(url, policy.Nonce)
	if err != nil {
		return attest.Verified{}, err
	}
	return attest.Verify(evidence, policy)
}

func fetchEvidence(baseURL string, nonce []byte) (attest.Evidence, error) {
	client := &http.Client{
		Timeout: requestTimeout,
		// A redirect could point the check at a different, honest enclave.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Get(strings.TrimRight(baseURL, "/") + "/attestation?nonce=" + hex.EncodeToString(nonce))
	if err != nil {
		return attest.Evidence{}, fmt.Errorf("fetch attestation: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return attest.Evidence{}, fmt.Errorf("fetch attestation: status %d", res.StatusCode)
	}
	var evidence attest.Evidence
	if err := json.NewDecoder(io.LimitReader(res.Body, maxEvidenceSize)).Decode(&evidence); err != nil {
		return attest.Evidence{}, fmt.Errorf("decode attestation: %w", err)
	}
	return evidence, nil
}

// readMeasurements reads the launch measurements of the accepted builds.
func readMeasurements(path string) ([][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read measurements: %w", err)
	}
	var file struct {
		Measurements []string `json:"measurements"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("decode measurements: %w", err)
	}
	if len(file.Measurements) == 0 {
		return nil, errors.New("measurements file lists no measurements")
	}
	measurements := make([][]byte, len(file.Measurements))
	for i, value := range file.Measurements {
		measurements[i], err = hex.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("decode measurement %d: %w", i, err)
		}
	}
	return measurements, nil
}

func printVerified(verified attest.Verified) {
	if verified.Platform == attest.PlatformDev {
		fmt.Println("WARNING: dev evidence is unsigned and proves nothing")
	}
	fmt.Println("platform:   ", verified.Platform)
	fmt.Println("public key: ", hex.EncodeToString(verified.PublicKey))
	if len(verified.Measurement) > 0 {
		fmt.Println("measurement:", hex.EncodeToString(verified.Measurement))
	}
}
