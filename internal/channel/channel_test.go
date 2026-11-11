package channel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func newKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestRequestAndReplyRoundTrip(t *testing.T) {
	enclaveKey := newKey(t)
	request, callerKey, err := Seal(enclaveKey.PublicKey(), []byte("question"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(request.Ciphertext, []byte("question")) {
		t.Fatal("request travels in the clear")
	}

	plaintext, enclaveReplyKey, err := Open(enclaveKey, request)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(plaintext) != "question" {
		t.Errorf("request = %q", plaintext)
	}

	reply, err := enclaveReplyKey.Seal([]byte("answer"))
	if err != nil {
		t.Fatalf("seal reply: %v", err)
	}
	answer, err := callerKey.Open(reply)
	if err != nil {
		t.Fatalf("open reply: %v", err)
	}
	if string(answer) != "answer" {
		t.Errorf("reply = %q", answer)
	}
}

func TestOpenRejectsAnotherEnclavesRequest(t *testing.T) {
	request, _, err := Seal(newKey(t).PublicKey(), []byte("question"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(newKey(t), request); err == nil {
		t.Error("opened a request sealed to a different key")
	}
}

func TestOpenRejectsTamperedRequest(t *testing.T) {
	enclaveKey := newKey(t)
	request, _, err := Seal(enclaveKey.PublicKey(), []byte("question"))
	if err != nil {
		t.Fatal(err)
	}
	request.Ciphertext[0] ^= 0xff
	if _, _, err := Open(enclaveKey, request); err == nil {
		t.Error("opened a tampered request")
	}
}

func TestReplyIsBoundToItsRequest(t *testing.T) {
	enclaveKey := newKey(t)
	_, firstCallerKey, err := Seal(enclaveKey.PublicKey(), []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := Seal(enclaveKey.PublicKey(), []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	_, secondReplyKey, err := Open(enclaveKey, second)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := secondReplyKey.Seal([]byte("answer to second"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := firstCallerKey.Open(reply); err == nil {
		t.Error("the reply to one request opened as the reply to another")
	}
}

func TestReplyRejectsTampering(t *testing.T) {
	enclaveKey := newKey(t)
	request, callerKey, err := Seal(enclaveKey.PublicKey(), []byte("question"))
	if err != nil {
		t.Fatal(err)
	}
	_, enclaveReplyKey, err := Open(enclaveKey, request)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := enclaveReplyKey.Seal([]byte("answer"))
	if err != nil {
		t.Fatal(err)
	}
	reply.Ciphertext[0] ^= 0xff
	if _, err := callerKey.Open(reply); err == nil {
		t.Error("opened a tampered reply")
	}
	reply.Nonce = nil
	if _, err := callerKey.Open(reply); err == nil {
		t.Error("opened a reply without a nonce")
	}
}
