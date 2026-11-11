package backendauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"
	"time"
)

var (
	testNow  = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	testBody = []byte(`{"sealed":"request"}`)
)

func newKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func TestSignedRequestNamesItsAccount(t *testing.T) {
	public, private := newKeys(t)
	header := Sign(private, "account-1", testBody, testNow)

	account, err := Account(public, header, testBody, testNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	if account != "account-1" {
		t.Errorf("account = %q", account)
	}
}

func TestUnsignedRequestIsToldApart(t *testing.T) {
	public, _ := newKeys(t)
	if _, err := Account(public, http.Header{}, testBody, testNow); !errors.Is(err, ErrUnsigned) {
		t.Errorf("err = %v, want ErrUnsigned", err)
	}
}

func TestSignatureDoesNotCarryOver(t *testing.T) {
	public, private := newKeys(t)
	otherPublic, _ := newKeys(t)
	signed := func() http.Header { return Sign(private, "account-1", testBody, testNow) }

	cases := map[string]struct {
		key    ed25519.PublicKey
		header http.Header
		body   []byte
		now    time.Time
	}{
		"another backend key": {otherPublic, signed(), testBody, testNow},
		"another body":        {public, signed(), []byte("other"), testNow},
		"another account": {public, func() http.Header {
			h := signed()
			h.Set(HeaderAccount, "account-2")
			return h
		}(), testBody, testNow},
		"no account": {public, func() http.Header {
			h := signed()
			h.Del(HeaderAccount)
			return h
		}(), testBody, testNow},
		"replayed later":  {public, signed(), testBody, testNow.Add(maxAge + time.Second)},
		"from the future": {public, signed(), testBody, testNow.Add(-maxAge - time.Second)},
		"garbage signature": {public, func() http.Header {
			h := signed()
			h.Set(HeaderSignature, "not base64!")
			return h
		}(), testBody, testNow},
	}
	for name, c := range cases {
		if _, err := Account(c.key, c.header, c.body, c.now); err == nil || errors.Is(err, ErrUnsigned) {
			t.Errorf("%s: err = %v, want a rejection", name, err)
		}
	}
}
