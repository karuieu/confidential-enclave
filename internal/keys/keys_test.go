package keys

import (
	"bytes"
	"errors"
	"testing"
)

const testAccount = "account-1"

var testKey = bytes.Repeat([]byte{0x42}, KeySize)

func TestPutThenKey(t *testing.T) {
	store := NewStore()
	id, err := store.Put(testAccount, PurposeTasks, testKey)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if id != ID(PurposeTasks, testKey) {
		t.Errorf("id = %s", id)
	}
	key, ok := store.Key(testAccount, PurposeTasks)
	if !ok || !bytes.Equal(key, testKey) {
		t.Errorf("Key = %x, %v", key, ok)
	}
}

func TestKeyIsScopedToAccountAndPurpose(t *testing.T) {
	store := NewStore()
	if _, err := store.Put(testAccount, PurposeTasks, testKey); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Key(testAccount, PurposeConnectors); ok {
		t.Error("a tasks key was handed out for connectors")
	}
	if _, ok := store.Key("account-2", PurposeTasks); ok {
		t.Error("one account's key was handed out for another")
	}
	if ID(PurposeTasks, testKey) == ID(PurposeConnectors, testKey) {
		t.Error("the same key has one ID for two purposes")
	}
}

func TestAccountHoldsOneKeyPerPurpose(t *testing.T) {
	store := NewStore()
	newer := bytes.Repeat([]byte{0x43}, KeySize)
	for _, key := range [][]byte{testKey, newer} {
		if _, err := store.Put(testAccount, PurposeTasks, key); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := store.Key(testAccount, PurposeTasks)
	if !bytes.Equal(key, newer) || len(store.keys) != 1 {
		t.Errorf("key = %x in %d slots, want the newer key in one", key, len(store.keys))
	}
}

func TestPutRejectsUnusableKeys(t *testing.T) {
	store := NewStore()
	if _, err := store.Put(testAccount, "memory", testKey); !errors.Is(err, ErrUnknownPurpose) {
		t.Errorf("unknown purpose: %v", err)
	}
	if _, err := store.Put(testAccount, PurposeTasks, testKey[:16]); !errors.Is(err, ErrKeySize) {
		t.Errorf("short key: %v", err)
	}
}

func TestStoreDoesNotKeepTheCallersSlice(t *testing.T) {
	store := NewStore()
	key := append([]byte(nil), testKey...)
	if _, err := store.Put(testAccount, PurposeTasks, key); err != nil {
		t.Fatal(err)
	}
	key[0] ^= 0xff
	stored, _ := store.Key(testAccount, PurposeTasks)
	if !bytes.Equal(stored, testKey) {
		t.Error("the stored key changed with the caller's slice")
	}
}
