// Command enclave is the program measured into the confidential VM image.
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"karui/enclave/internal/attest"
	"karui/enclave/internal/boot"
	"karui/enclave/internal/server"
)

// The server is reachable from the whole internet, so slow or oversized
// requests are cut off. A reply can wait a minute for a connector's server.
const (
	readTimeout    = 10 * time.Second
	writeTimeout   = 75 * time.Second
	idleTimeout    = 60 * time.Second
	maxHeaderBytes = 8 << 10
)

const (
	initProcessID    = 1
	errorDisplayTime = time.Minute
	vmListen         = ":5000"
)

func main() {
	dev := flag.Bool("dev", false, "run outside a confidential VM: unsigned attestation")
	listen := flag.String("listen", "127.0.0.1:5000", "TCP address to accept on")
	backendKey := flag.String("backend-key", "", "hex Ed25519 public key the Karui backend signs requests with")
	flag.Parse()

	if os.Getpid() != initProcessID {
		if err := runFromFlags(*dev, *listen, *backendKey); err != nil {
			slog.Error("enclave stopped", "error", err)
			os.Exit(1)
		}
		return
	}
	// In the VM image this program is the init process and nothing passes it flags.
	err := runAsInit()
	slog.Error("enclave stopped", "error", err)
	// When init exits the kernel panics and its trace scrolls the error off
	// the console, so the error stays up for a while first.
	time.Sleep(errorDisplayTime)
	os.Exit(1)
}

func runFromFlags(dev bool, listen, backendKeyHex string) error {
	backendKey, err := hex.DecodeString(backendKeyHex)
	if err != nil || len(backendKey) != ed25519.PublicKeySize {
		return errors.New("-backend-key must be a hex Ed25519 public key")
	}
	return run(dev, listen, backendKey)
}

func runAsInit() error {
	settings, err := boot.Prepare()
	if err != nil {
		return fmt.Errorf("boot: %w", err)
	}
	return run(settings.Dev, vmListen, settings.BackendKey)
}

func run(dev bool, listen string, backendKey ed25519.PublicKey) error {
	// The key lives only in this process's memory: a restart makes a new one.
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate enclave key: %w", err)
	}
	attester, err := openAttester(dev)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	slog.Info("enclave listening", "address", listener.Addr().String(), "dev", dev)

	srv := &http.Server{
		Handler:        server.New(attester, key, backendKey),
		ReadTimeout:    readTimeout,
		WriteTimeout:   writeTimeout,
		IdleTimeout:    idleTimeout,
		MaxHeaderBytes: maxHeaderBytes,
	}
	return srv.Serve(server.LimitConnections(listener))
}

func openAttester(dev bool) (attest.Attester, error) {
	if dev {
		return attest.Dev{}, nil
	}
	return attest.OpenSNP()
}
