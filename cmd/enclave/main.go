// Command enclave is the program measured into the confidential VM image.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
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

// The server is reachable from the whole internet and answers only small
// requests, so slow or oversized ones are cut off.
const (
	readTimeout    = 10 * time.Second
	writeTimeout   = 30 * time.Second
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
	flag.Parse()

	if os.Getpid() != initProcessID {
		if err := run(*dev, *listen); err != nil {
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

func runAsInit() error {
	settings, err := boot.Prepare()
	if err != nil {
		return fmt.Errorf("boot: %w", err)
	}
	return run(settings.Dev, vmListen)
}

func run(dev bool, listen string) error {
	// The key lives only in this process's memory: a restart makes a new one.
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate sealing key: %w", err)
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
		Handler:        server.New(attester, key.PublicKey().Bytes()),
		ReadTimeout:    readTimeout,
		WriteTimeout:   writeTimeout,
		IdleTimeout:    idleTimeout,
		MaxHeaderBytes: maxHeaderBytes,
	}
	return srv.Serve(listener)
}

func openAttester(dev bool) (attest.Attester, error) {
	if dev {
		return attest.Dev{}, nil
	}
	return attest.OpenSNP()
}
