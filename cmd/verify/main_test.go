package main

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"karui/enclave/internal/attest"
	"karui/enclave/internal/server"
)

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
	publicKey := []byte("0123456789abcdef0123456789abcdef")
	enclave := httptest.NewServer(server.New(attest.Dev{}, publicKey))
	defer enclave.Close()

	if _, err := run(enclave.URL, "", false); err == nil {
		t.Fatal("dev enclave accepted without -insecure-dev")
	}
	verified, err := run(enclave.URL, "", true)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if string(verified.PublicKey) != string(publicKey) {
		t.Errorf("public key = %q, want %q", verified.PublicKey, publicKey)
	}
}

func TestRunDoesNotFollowRedirects(t *testing.T) {
	enclave := httptest.NewServer(server.New(attest.Dev{}, nil))
	defer enclave.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, enclave.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer redirector.Close()

	if _, err := run(redirector.URL, "", true); err == nil {
		t.Fatal("followed a redirect to another enclave")
	}
}
