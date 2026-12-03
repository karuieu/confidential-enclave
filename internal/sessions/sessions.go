// Package sessions rejects replayed operations within an account's session.
// Expiration uses monotonic elapsed time. Expired session IDs stay invalid.
package sessions

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	lifetime = time.Hour
	// A browser tab holds one session, so this covers an account's devices.
	maxPerAccount = 8
	// Cap the replay history each session holds in memory.
	maxRequests = 4096

	idSize = 16
)

var (
	// ErrExpired tells the caller to open a new session and send again.
	ErrExpired  = errors.New("session expired")
	ErrRepeated = errors.New("request was already answered")
)

type session struct {
	account string
	opened  time.Time
	// A replay retains its HPKE encapsulation, which is bound to the ciphertext.
	answered map[string]struct{}
}

type Store struct {
	mu       sync.Mutex
	sessions map[string]*session
	now      func() time.Time
}

func NewStore() *Store {
	return &Store{sessions: map[string]*session{}, now: time.Now}
}

// Open starts a session for the account and returns its ID. An account at its
// limit loses its oldest session.
func (s *Store) Open(account string) (string, error) {
	random := make([]byte, idSize)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	id := hex.EncodeToString(random)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.makeRoom(account, now)
	s.sessions[id] = &session{account: account, opened: now, answered: map[string]struct{}{}}
	return id, nil
}

// Use records the request's HPKE encapsulation before execution.
// An operation that fails after this point still consumes its encapsulation.
func (s *Store) Use(account, id string, encapsulation []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.sessions[id]
	if !ok || held.account != account {
		return ErrExpired
	}
	if s.now().Sub(held.opened) > lifetime || len(held.answered) >= maxRequests {
		delete(s.sessions, id)
		return ErrExpired
	}
	request := string(encapsulation)
	if _, repeated := held.answered[request]; repeated {
		return ErrRepeated
	}
	held.answered[request] = struct{}{}
	return nil
}

func (s *Store) makeRoom(account string, now time.Time) {
	held, oldest := 0, ""
	for id, candidate := range s.sessions {
		if now.Sub(candidate.opened) > lifetime {
			delete(s.sessions, id)
			continue
		}
		if candidate.account != account {
			continue
		}
		held++
		if oldest == "" || candidate.opened.Before(s.sessions[oldest].opened) {
			oldest = id
		}
	}
	if held >= maxPerAccount {
		delete(s.sessions, oldest)
	}
}
