package channel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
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

// The app seals with its own HPKE (karui-webclient, lib/enclave/karuiChannel.ts).
// Both repos pin the same vector, so neither drifts alone: the request is what
// the app seals with the one-time key 0x21..0x40, the reply what the enclave
// answered.
func TestChannelMatchesTheAppsVector(t *testing.T) {
	const (
		encapsulation   = "WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns="
		ciphertext      = "Xry5lPKp8hvCuL7ddIyeB9nuZ5GB/gQI3+TYlrLW7h5u"
		replyNonce      = "i8fd9wQq17R+FerB"
		replyCiphertext = "4Wb9dp6ruWobIykE0Lw1vKVmgz57SGMUOiQd8w3YPB8="
	)
	decode := func(encoded string) []byte {
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	key, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}

	plaintext, replyKey, err := Open(key, Request{Encapsulation: decode(encapsulation), Ciphertext: decode(ciphertext)})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(plaintext) != `{"method":"ping"}` {
		t.Errorf("request = %s", plaintext)
	}
	answer, err := replyKey.Open(Reply{Nonce: decode(replyNonce), Ciphertext: decode(replyCiphertext)})
	if err != nil {
		t.Fatalf("open reply: %v", err)
	}
	if string(answer) != `{"value":"pong"}` {
		t.Errorf("reply = %s", answer)
	}
}
