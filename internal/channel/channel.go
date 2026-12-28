package channel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"fmt"
)

const replyKeySize = 32

// suite is one version of the channel. Its labels separate its keys from any
// other use of the same enclave key.
type suite struct {
	kem        hpke.KEM
	info       string
	replyLabel string
}

var (
	// hybrid stays closed unless both ML-KEM-768 and X25519 are broken, so
	// traffic recorded today withstands a later quantum computer.
	hybrid = suite{hpke.MLKEM768X25519(), "karui-enclave-channel-v2", "karui-enclave-channel-v2 reply"}
	// x25519 serves the apps released before hybrid.
	x25519 = suite{hpke.DHKEM(ecdh.X25519()), "karui-enclave-channel-v1", "karui-enclave-channel-v1 reply"}
)

const (
	// HybridKeySize is the length of an ML-KEM-768 public key and an X25519 one.
	HybridKeySize = 1184 + 32
	x25519KeySize = 32
)

// Keys are the enclave's private keys, one for each version of the channel.
type Keys struct {
	hybrid hpke.PrivateKey
	x25519 hpke.PrivateKey
}

func NewKeys() (*Keys, error) {
	hybridKey, err := hybrid.kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate hybrid key: %w", err)
	}
	x25519Key, err := x25519.kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	return &Keys{hybrid: hybridKey, x25519: x25519Key}, nil
}

func (k *Keys) HybridPublicKey() []byte { return k.hybrid.PublicKey().Bytes() }

func (k *Keys) X25519PublicKey() []byte { return k.x25519.PublicKey().Bytes() }

// Request is a message sealed to the enclave's public key.
type Request struct {
	// Encapsulation is what the enclave needs to finish the key exchange, new for every request.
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

// Seal takes either of the enclave's public keys; its length names the version.
func Seal(enclaveKey, plaintext []byte) (Request, *ReplyKey, error) {
	version := hybrid
	if len(enclaveKey) == x25519KeySize {
		version = x25519
	}
	recipient, err := version.kem.NewPublicKey(enclaveKey)
	if err != nil {
		return Request{}, nil, fmt.Errorf("use enclave key: %w", err)
	}
	encapsulation, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(version.info))
	if err != nil {
		return Request{}, nil, fmt.Errorf("start key exchange: %w", err)
	}
	ciphertext, err := sender.Seal(nil, plaintext)
	if err != nil {
		return Request{}, nil, fmt.Errorf("seal request: %w", err)
	}
	replyKey, err := version.newReplyKey(sender, encapsulation)
	if err != nil {
		return Request{}, nil, err
	}
	return Request{Encapsulation: encapsulation, Ciphertext: ciphertext}, replyKey, nil
}

func (k *Keys) Open(request Request) ([]byte, *ReplyKey, error) {
	version, key := hybrid, k.hybrid
	if len(request.Encapsulation) == x25519KeySize {
		version, key = x25519, k.x25519
	}
	recipient, err := hpke.NewRecipient(request.Encapsulation, key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(version.info))
	if err != nil {
		return nil, nil, fmt.Errorf("finish key exchange: %w", err)
	}
	plaintext, err := recipient.Open(nil, request.Ciphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("open request: %w", err)
	}
	replyKey, err := version.newReplyKey(recipient, request.Encapsulation)
	if err != nil {
		return nil, nil, err
	}
	return plaintext, replyKey, nil
}

type exporter interface {
	Export(exporterContext string, length int) ([]byte, error)
}

func (s suite) newReplyKey(exchange exporter, encapsulation []byte) (*ReplyKey, error) {
	secret, err := exchange.Export(s.replyLabel, replyKeySize)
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
