// Package channel encrypts requests to the enclave's attested key and the
// replies to them, so that nothing between the caller and the enclave's
// memory can read either. It is HPKE (RFC 9180) in base mode with
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM.
//
// The channel does not stop a sealed request from being sent again, so
// whatever is carried over it has to be safe to repeat.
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

// ReplyKey encrypts or decrypts the one reply to a request. Both sides derive
// it from the request's key exchange, and it is bound to that request.
type ReplyKey struct {
	aead          cipher.AEAD
	encapsulation []byte
}

// Seal encrypts a request to the enclave. It runs in the caller.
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

// Open decrypts a request. It runs in the enclave.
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

// Seal encrypts the reply. The key is used for this one reply only, so a
// random nonce cannot repeat.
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
