// Package channel seals requests with RFC 9180 HPKE in base mode using X25519, HKDF-SHA256, and AES-256-GCM.
// Replies use an exported key, and internal/sessions enforces replay protection for session-bound calls.
package channel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"fmt"
)

const (
	// info and replyLabel separate this protocol's keys from any other use
	// of the same enclave key.
	info       = "karui-enclave-channel-v1"
	replyLabel = "karui-enclave-channel-v1 reply"

	replyKeySize = 32
)

// Request is a message sealed to the enclave's public key.
type Request struct {
	// Encapsulation is the sender's one-time public key.
	Encapsulation []byte `json:"encapsulation"`
	Ciphertext    []byte `json:"ciphertext"`
}

// Reply is the enclave's answer, readable only by the sender of the request.
type Reply struct {
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// ReplyKey is derived from the request's HPKE context and bound to its encapsulation.
type ReplyKey struct {
	aead          cipher.AEAD
	encapsulation []byte
}

// Seal encrypts a request to the enclave's attested key.
func Seal(enclaveKey *ecdh.PublicKey, plaintext []byte) (Request, *ReplyKey, error) {
	recipient, err := hpke.NewDHKEMPublicKey(enclaveKey)
	if err != nil {
		return Request{}, nil, fmt.Errorf("use enclave key: %w", err)
	}
	encapsulation, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return Request{}, nil, fmt.Errorf("start key exchange: %w", err)
	}
	ciphertext, err := sender.Seal(nil, plaintext)
	if err != nil {
		return Request{}, nil, fmt.Errorf("seal request: %w", err)
	}
	replyKey, err := newReplyKey(sender, encapsulation)
	if err != nil {
		return Request{}, nil, err
	}
	return Request{Encapsulation: encapsulation, Ciphertext: ciphertext}, replyKey, nil
}

func Open(enclaveKey *ecdh.PrivateKey, request Request) ([]byte, *ReplyKey, error) {
	key, err := hpke.NewDHKEMPrivateKey(enclaveKey)
	if err != nil {
		return nil, nil, fmt.Errorf("use enclave key: %w", err)
	}
	recipient, err := hpke.NewRecipient(request.Encapsulation, key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, nil, fmt.Errorf("finish key exchange: %w", err)
	}
	plaintext, err := recipient.Open(nil, request.Ciphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("open request: %w", err)
	}
	replyKey, err := newReplyKey(recipient, request.Encapsulation)
	if err != nil {
		return nil, nil, err
	}
	return plaintext, replyKey, nil
}

type exporter interface {
	Export(exporterContext string, length int) ([]byte, error)
}

func newReplyKey(exchange exporter, encapsulation []byte) (*ReplyKey, error) {
	secret, err := exchange.Export(replyLabel, replyKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive reply key: %w", err)
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, fmt.Errorf("derive reply key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("derive reply key: %w", err)
	}
	return &ReplyKey{aead: aead, encapsulation: encapsulation}, nil
}

// Seal uses a fresh random nonce because replaying a request can reuse the reply key.
func (k *ReplyKey) Seal(plaintext []byte) (Reply, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Reply{}, fmt.Errorf("generate nonce: %w", err)
	}
	return Reply{Nonce: nonce, Ciphertext: k.aead.Seal(nil, nonce, plaintext, k.encapsulation)}, nil
}

func (k *ReplyKey) Open(reply Reply) ([]byte, error) {
	if len(reply.Nonce) != k.aead.NonceSize() {
		return nil, fmt.Errorf("reply nonce must be %d bytes", k.aead.NonceSize())
	}
	plaintext, err := k.aead.Open(nil, reply.Nonce, reply.Ciphertext, k.encapsulation)
	if err != nil {
		return nil, fmt.Errorf("open reply: %w", err)
	}
	return plaintext, nil
}
