// Package keys holds the keys users hand to the enclave so it can work for
// them while their browser is closed. They live only in memory: a restart
// forgets them and each browser provisions its keys again.
package keys

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
)

// An account has one key per feature, created in the browser the first time
// the feature is used. The enclave never sees the key that protects the
// account.
const (
	PurposeTasks      = "tasks"
	PurposeConnectors = "connectors"
)

const (
	KeySize = 32

	idDomain = "karui-enclave-key-id-v1\x00"
)

var (
	ErrUnknownPurpose = errors.New("unknown key purpose")
	ErrKeySize        = errors.New("key must be 32 bytes")
)

type Store struct {
	mu   sync.RWMutex
	keys map[slot][]byte
}

// slot is the one place a key can sit: an account holds at most one key per
// purpose, so the store cannot grow past the number of accounts.
type slot struct{ account, purpose string }

func NewStore() *Store {
	return &Store{keys: map[slot][]byte{}}
}

// ID names a key without revealing it, so a browser can ask whether the
// enclave still holds the key it expects.
func ID(purpose string, key []byte) string {
	hash := sha256.New()
	hash.Write([]byte(idDomain))
	hash.Write([]byte(purpose))
	hash.Write([]byte{0})
	hash.Write(key)
	return hex.EncodeToString(hash.Sum(nil))
}

// Put stores the account's key for a purpose, replacing an earlier one, and
// returns its ID.
func (s *Store) Put(account, purpose string, key []byte) (string, error) {
	if purpose != PurposeTasks && purpose != PurposeConnectors {
		return "", ErrUnknownPurpose
	}
	if len(key) != KeySize {
		return "", ErrKeySize
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[slot{account, purpose}] = append([]byte(nil), key...)
	return ID(purpose, key), nil
}

func (s *Store) Key(account, purpose string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key, ok := s.keys[slot{account, purpose}]
	return key, ok
}
