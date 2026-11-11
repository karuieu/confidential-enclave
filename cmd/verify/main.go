// Command verify checks a running enclave against the measurements of a build.
package main

import (
	"bytes"
	"crypto/ecdh"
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
	"karui/enclave/internal/channel"
	"karui/enclave/internal/server"
)

const (
	requestTimeout  = 15 * time.Second
	maxResponseSize = 64 << 10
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
	enclave := enclaveClient{baseURL: strings.TrimRight(url, "/"), http: newHTTPClient()}
	evidence, err := enclave.fetchEvidence(policy.Nonce)
	if err != nil {
		return attest.Verified{}, err
	}
	verified, err := attest.Verify(evidence, policy)
	if err != nil {
		return attest.Verified{}, err
	}
	// The evidence could have been relayed from the real enclave. An answer
	// over the sealed channel shows this address reaches the key's holder.
	if err := enclave.ping(verified.PublicKey); err != nil {
		return attest.Verified{}, fmt.Errorf("sealed channel: %w", err)
	}
	return verified, nil
}

type enclaveClient struct {
	baseURL string
	http    *http.Client
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		// A redirect could point the check at a different, honest enclave.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c enclaveClient) fetchEvidence(nonce []byte) (attest.Evidence, error) {
	res, err := c.http.Get(c.baseURL + "/attestation?nonce=" + hex.EncodeToString(nonce))
	if err != nil {
		return attest.Evidence{}, fmt.Errorf("fetch attestation: %w", err)
	}
	var evidence attest.Evidence
	if err := decodeResponse(res, &evidence); err != nil {
		return attest.Evidence{}, fmt.Errorf("fetch attestation: %w", err)
	}
	return evidence, nil
}

func (c enclaveClient) ping(publicKey []byte) error {
	enclaveKey, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("read enclave key: %w", err)
	}
	call, err := json.Marshal(server.Call{Method: server.MethodPing})
	if err != nil {
		return err
	}
	request, replyKey, err := channel.Seal(enclaveKey, call)
	if err != nil {
		return err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	res, err := c.http.Post(c.baseURL+"/channel", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	var reply channel.Reply
	if err := decodeResponse(res, &reply); err != nil {
		return err
	}
	answer, err := replyKey.Open(reply)
	if err != nil {
		return err
	}
	var result server.Result
	if err := json.Unmarshal(answer, &result); err != nil {
		return fmt.Errorf("decode result: %w", err)
	}
	if result.Error != "" {
		return errors.New(result.Error)
	}
	return nil
}

func decodeResponse(res *http.Response, into any) error {
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxResponseSize)).Decode(into); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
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
	fmt.Println("channel:     sealed ping answered")
}
