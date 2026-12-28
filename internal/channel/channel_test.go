package channel

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func newKeys(t *testing.T) *Keys {
	t.Helper()
	keys, err := NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// forEachKey runs a test over both versions of the channel.
func forEachKey(t *testing.T, test func(t *testing.T, publicKey func(*Keys) []byte)) {
	t.Helper()
	t.Run("hybrid", func(t *testing.T) { test(t, (*Keys).HybridPublicKey) })
	t.Run("X25519", func(t *testing.T) { test(t, (*Keys).X25519PublicKey) })
}

func TestRequestAndReplyRoundTrip(t *testing.T) {
	forEachKey(t, func(t *testing.T, publicKey func(*Keys) []byte) {
		keys := newKeys(t)
		request, callerKey, err := Seal(publicKey(keys), []byte("question"))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if bytes.Contains(request.Ciphertext, []byte("question")) {
			t.Fatal("request travels in the clear")
		}

		plaintext, enclaveReplyKey, err := keys.Open(request)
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
	})
}

func TestSealRejectsAKeyOfAnotherLength(t *testing.T) {
	key := newKeys(t).HybridPublicKey()
	for _, wrong := range [][]byte{nil, key[:31], key[:len(key)-1], append(key, 0)} {
		if _, _, err := Seal(wrong, []byte("question")); err == nil {
			t.Errorf("sealed to a key of %d bytes", len(wrong))
		}
	}
}

func TestOpenRejectsAnotherEnclavesRequest(t *testing.T) {
	forEachKey(t, func(t *testing.T, publicKey func(*Keys) []byte) {
		request, _, err := Seal(publicKey(newKeys(t)), []byte("question"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := newKeys(t).Open(request); err == nil {
			t.Error("opened a request sealed to a different key")
		}
	})
}

// Each half of the hybrid encapsulation counts, the ML-KEM one and the X25519 one.
func TestOpenRejectsTamperedRequest(t *testing.T) {
	forEachKey(t, func(t *testing.T, publicKey func(*Keys) []byte) {
		keys := newKeys(t)
		request, _, err := Seal(publicKey(keys), []byte("question"))
		if err != nil {
			t.Fatal(err)
		}
		last := len(request.Encapsulation) - 2
		for name, bytes := range map[string]*byte{
			"ciphertext":                 &request.Ciphertext[0],
			"start of the encapsulation": &request.Encapsulation[0],
			"end of the encapsulation":   &request.Encapsulation[last],
		} {
			*bytes ^= 0x01
			if _, _, err := keys.Open(request); err == nil {
				t.Errorf("opened a request with a changed %s", name)
			}
			*bytes ^= 0x01
		}
	})
}

func TestReplyIsBoundToItsRequest(t *testing.T) {
	keys := newKeys(t)
	_, firstCallerKey, err := Seal(keys.HybridPublicKey(), []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := Seal(keys.HybridPublicKey(), []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	_, secondReplyKey, err := keys.Open(second)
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
	keys := newKeys(t)
	request, callerKey, err := Seal(keys.HybridPublicKey(), []byte("question"))
	if err != nil {
		t.Fatal(err)
	}
	_, enclaveReplyKey, err := keys.Open(request)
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

// Every client pins these vectors too, so no side drifts alone. A client's HPKE
// library sealed the request to the key made of the bytes 0x01..0x20, and the
// reply is what the enclave answered.
func TestChannelMatchesTheClientsVectors(t *testing.T) {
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
	hybridKey, err := hybrid.kem.NewPrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	x25519Key, err := x25519.kem.NewPrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	keys := &Keys{hybrid: hybridKey, x25519: x25519Key}

	for name, vector := range map[string]struct{ encapsulation, ciphertext, replyNonce, replyCiphertext string }{
		"hybrid": {
			encapsulation:   "P7+SKhQXG6rqIRrvrg0rb6du0vklfrdbdyn9K6VwgP/vmm/z2+rJCxHTrqCxnRm2LcMAkiuNdp6apkuSh6iSjYTdeu/UZlLK8evMZImZi7FUnDlNtKxb17t0KcMMBME1uyPTnY77WJyqMvfdejjkWmDVdsKgCCfnCXBKDMXR4I53X/QrJzuBWthYrl0UXiym454bIfSg3q3NmxB/Z0UDW5FM7m+42YyKlK4Ivkdpj3Bqd7uV/7ryKR8DnQxv5lUygpt1UyYaOORpv8teVCsyLv3m3TMH23vPtD40GJ72nH1yoj92HuFcFTIq3Hoc5hpgH49gZOHeyb0UX3MTRL5jGdCCfz+6CzgvUAioJOJ4GF+dGvXgqUP+IvINdGgjsLEnkwumFNIfBeOxOFhbrBjlNrkNk6kXL9SVhGSpqqoOlk27sai+51ag+2uHXzxK2fbTfu54XiQeH0EyuibX6ce8qVwv3GbeDtoqPBgwFUA3HkneILg/SfCe/MDmzB/UkhnwlS60BUBdLwQvOX1PXVDNJzhFIfmJvPtU6ZUngtkqGUH4uikzcJ6vyoGU7zq7gJGUDxO3Fq92rC5ln6cyUP8wMaAMxkNnu/qHRy2PaFX4/HSJiujwMeF0iI0SBf0WISXtFS5/4phvrIXF7uFwfJvjeJMw5JJY6aONoTaOGm5hOICfQzBeQMVPJpr8Bibh7nlkInwk2WoB0hxZBUjCXdLGxAARBm9wDQqw3FderZapIbkMyb2M3MFZaTjKgmL/6E1DFCGhgvcbxEAKu2XSe1U4SwORwa1sK+9kK3dbmxbHNA9BO2HGBUKjQx+iOGS8j4Qkf4uWonPrWSV7ud/vdvUvJnL+fco9fSN2PLx1wUxxSLPpujr5y/9oVzlpueoklsB1MOIBg68W21inDDrZVnu/F3ADJxIMmetTTJHIXz3mrvnjqDkhYxqm/3fvg1iX5aGLVKpgavjdA/9Bq8NcRJ60qPZox2GlbL81TFtXRGGCGH8z5kv/L35lXqdGwtKm0/me0NSlbFJToYF5KXF2OVy2EXK+tMfyknomtDdZbQ2ckJCwGr5NLo4oKvOE0SCZSSUc6RqTcJYTCp/wPFSIR2U77wz+y+3snZFhXg7LC1BoOk1X/EJoLHnJ/cgNCcAHSdrvKagUExnQhlD3+9ICDZY1R2sIUiue/JP1H0+4DwbbnxMGvX4RP6EV6dfZtt/ce4SlWbS2C/i+uRvGvN2HSQZ1xqvk0+PTPcyM1UloXkdG6mAM+Sce7/7pGIwUEzsScqSGveWaVBY+TPdL1W9mGAxVIIVgTImL9WPJU2g8dgY/K1xGnBcf4G0lYwuMq58Qnt93m1Q9N3+EQXwaYFyKeZY6+KzO8mzU4huVEkDWokEuDESJPQI7QRiNGwUDemMJRVBQ5Ji3Y8IdTLui36Zz+aPCcZxGjYNYps5tUsFayM2vWtaoixC+uIDXlP6anfnm+UMgcpQOrvJmmpMfQIM7EpWxMQ==",
			ciphertext:      "gGoQ5lz6s1tpqYoNMk/Odq03qOCIcf2ML20ioUj65EDE",
			replyNonce:      "CdjfTn8m8MPUIDS5",
			replyCiphertext: "kRIlHr81Y3BS5R6DiNSE/EAxJ2dJ7TSR1a9K7JIn9po=",
		},
		"X25519": {
			encapsulation:   "WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns=",
			ciphertext:      "Xry5lPKp8hvCuL7ddIyeB9nuZ5GB/gQI3+TYlrLW7h5u",
			replyNonce:      "i8fd9wQq17R+FerB",
			replyCiphertext: "4Wb9dp6ruWobIykE0Lw1vKVmgz57SGMUOiQd8w3YPB8=",
		},
	} {
		plaintext, replyKey, err := keys.Open(Request{Encapsulation: decode(vector.encapsulation), Ciphertext: decode(vector.ciphertext)})
		if err != nil {
			t.Fatalf("%s: Open: %v", name, err)
		}
		if string(plaintext) != `{"method":"ping"}` {
			t.Errorf("%s: request = %s", name, plaintext)
		}
		answer, err := replyKey.Open(Reply{Nonce: decode(vector.replyNonce), Ciphertext: decode(vector.replyCiphertext)})
		if err != nil {
			t.Fatalf("%s: open reply: %v", name, err)
		}
		if string(answer) != `{"value":"pong"}` {
			t.Errorf("%s: reply = %s", name, answer)
		}
	}
}
