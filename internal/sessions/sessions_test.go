package sessions

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

const account = "account-1"

func newStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	store := NewStore()
	store.now = func() time.Time { return now }
	return store, &now
}

func open(t *testing.T, store *Store, account string) string {
	t.Helper()
	id, err := store.Open(account)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRequestIsAnsweredOnce(t *testing.T) {
	store, _ := newStore(t)
	id := open(t, store, account)

	if err := store.Use(account, id, []byte("request-1")); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := store.Use(account, id, []byte("request-1")); !errors.Is(err, ErrRepeated) {
		t.Errorf("second use: %v, want ErrRepeated", err)
	}
	if err := store.Use(account, id, []byte("request-2")); err != nil {
		t.Errorf("another request: %v", err)
	}
}

func TestSessionBelongsToItsAccount(t *testing.T) {
	store, _ := newStore(t)
	id := open(t, store, account)

	if err := store.Use("account-2", id, []byte("request")); !errors.Is(err, ErrExpired) {
		t.Errorf("another account: %v, want ErrExpired", err)
	}
	if err := store.Use(account, "no-such-session", []byte("request")); !errors.Is(err, ErrExpired) {
		t.Errorf("unknown session: %v, want ErrExpired", err)
	}
}

func TestEndedSessionNeverAnswersAgain(t *testing.T) {
	store, now := newStore(t)
	id := open(t, store, account)
	if err := store.Use(account, id, []byte("request")); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(lifetime + time.Second)
	if err := store.Use(account, id, []byte("request")); !errors.Is(err, ErrExpired) {
		t.Errorf("after the lifetime: %v, want ErrExpired", err)
	}
	// Turning the clock back does not bring the session back.
	*now = now.Add(-2 * lifetime)
	if err := store.Use(account, id, []byte("request")); !errors.Is(err, ErrExpired) {
		t.Errorf("after the clock went back: %v, want ErrExpired", err)
	}
}

func TestSessionEndsAtItsRequestLimit(t *testing.T) {
	store, _ := newStore(t)
	id := open(t, store, account)
	for i := range maxRequests {
		if err := store.Use(account, id, []byte(strconv.Itoa(i))); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if err := store.Use(account, id, []byte("one more")); !errors.Is(err, ErrExpired) {
		t.Errorf("past the limit: %v, want ErrExpired", err)
	}
}

func TestAccountAtItsLimitLosesTheOldestSession(t *testing.T) {
	store, now := newStore(t)
	oldest := open(t, store, account)
	other := open(t, store, "account-2")
	for range maxPerAccount {
		*now = now.Add(time.Second)
		open(t, store, account)
	}

	if err := store.Use(account, oldest, []byte("request")); !errors.Is(err, ErrExpired) {
		t.Errorf("oldest session: %v, want ErrExpired", err)
	}
	if err := store.Use("account-2", other, []byte("request")); err != nil {
		t.Errorf("another account's session: %v", err)
	}
	if held := len(store.sessions); held != maxPerAccount+1 {
		t.Errorf("sessions held = %d, want %d", held, maxPerAccount+1)
	}
}

func TestOpeningDropsEndedSessions(t *testing.T) {
	store, now := newStore(t)
	open(t, store, account)
	*now = now.Add(lifetime + time.Second)
	open(t, store, "account-2")

	if held := len(store.sessions); held != 1 {
		t.Errorf("sessions held = %d, want 1", held)
	}
}
