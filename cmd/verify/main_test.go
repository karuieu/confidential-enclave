package main

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"karui/enclave/internal/attest"
	"karui/enclave/internal/channel"
	"karui/enclave/internal/server"
)

func startEnclave(t *testing.T, attester attest.Attester) *httptest.Server {
	t.Helper()
	handler, err := server.New(attester, nil)
	if err != nil {
		t.Fatal(err)
	}
	enclave := httptest.NewServer(handler)
	t.Cleanup(enclave.Close)
	return enclave
}

// relayedEvidence serves another enclave's evidence without holding its key.
type relayedEvidence struct{ publicKey []byte }

func (r relayedEvidence) Attest(nonce, _ []byte) (attest.Evidence, error) {
	return attest.Dev{}.Attest(nonce, r.publicKey)
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "measurements.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadMeasurements(t *testing.T) {
	path := writeFile(t, `{"measurements": ["00ff", "abcd"]}`)

	measurements, err := readMeasurements(path)
	if err != nil {
		t.Fatalf("readMeasurements: %v", err)
	}
	if len(measurements) != 2 || hex.EncodeToString(measurements[0]) != "00ff" || hex.EncodeToString(measurements[1]) != "abcd" {
		t.Errorf("measurements = %x", measurements)
	}
}

func TestReadMeasurementsRejectsUnusableFiles(t *testing.T) {
	for name, content := range map[string]string{
		"empty list": `{"measurements": []}`,
		"bad hex":    `{"measurements": ["zz"]}`,
		"not JSON":   `measurement=00`,
	} {
		if _, err := readMeasurements(writeFile(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunAgainstDevEnclave(t *testing.T) {
	enclave := startEnclave(t, attest.Dev{})

	if _, err := run(enclave.URL, "", false); err == nil {
		t.Fatal("dev enclave accepted without -insecure-dev")
	}
	if _, err := run(enclave.URL, "", true); err != nil {
		t.Fatalf("run: %v", err)
	}
}

func TestRunDoesNotFollowRedirects(t *testing.T) {
	enclave := startEnclave(t, attest.Dev{})
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, enclave.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer redirector.Close()

	if _, err := run(redirector.URL, "", true); err == nil {
		t.Fatal("followed a redirect to another enclave")
	}
}

func TestRunRejectsRelayedEvidence(t *testing.T) {
	other, err := channel.NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	impostor := startEnclave(t, relayedEvidence{publicKey: other.HybridPublicKey()})

	if _, err := run(impostor.URL, "", true); err == nil {
		t.Fatal("accepted an address that does not hold the attested key")
	}
}

// A server between the verifier and the enclave can drop the request for the
// hybrid key.
func TestRunRejectsTheOldKey(t *testing.T) {
	enclave := startEnclave(t, attest.Dev{})
	stripper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, _ := url.Parse(enclave.URL)
		query := r.URL.Query()
		query.Del("channel")
		r.URL.RawQuery = query.Encode()
		httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
	}))
	defer stripper.Close()

	if _, err := run(stripper.URL, "", true); err == nil {
		t.Fatal("accepted a key without ML-KEM-768")
	}
}
