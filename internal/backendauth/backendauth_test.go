package backendauth

import (
	"bytes"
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

// identify is what the enclave does with a request: the headers first, the
// body once it is read.
func identify(key ed25519.PublicKey, header http.Header, body []byte, now time.Time) (Caller, error) {
	caller, err := Identify(key, header, now)
	if err == nil && !BodyMatches(header, body) {
		return Caller{}, errors.New("another body")
	}
	return caller, err
}

func TestSignedRequestNamesItsAccount(t *testing.T) {
	public, private := newKeys(t)
	header := Sign(private, "account-1", GrantSearch, testBody, testNow)

	caller, err := identify(public, header, testBody, testNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	if caller != (Caller{Account: "account-1", Grant: GrantSearch}) {
		t.Errorf("caller = %+v", caller)
	}
}

func TestUnsignedRequestIsToldApart(t *testing.T) {
	public, _ := newKeys(t)
	if _, err := identify(public, http.Header{}, testBody, testNow); !errors.Is(err, ErrUnsigned) {
		t.Errorf("err = %v, want ErrUnsigned", err)
	}
}

func TestSignatureDoesNotCarryOver(t *testing.T) {
	public, private := newKeys(t)
	otherPublic, _ := newKeys(t)
	signed := func() http.Header { return Sign(private, "account-1", GrantConnectors, testBody, testNow) }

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
		"another grant": {public, func() http.Header {
			h := signed()
			h.Set(HeaderGrant, string(GrantSearch))
			return h
		}(), testBody, testNow},
		"an unknown grant": {public, func() http.Header {
			h := signed()
			h.Set(HeaderGrant, "everything")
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
		if _, err := identify(c.key, c.header, c.body, c.now); err == nil || errors.Is(err, ErrUnsigned) {
			t.Errorf("%s: err = %v, want a rejection", name, err)
		}
	}
}

// The backend signs with its own copy of this format (karui-backend,
// internal/enclave). Both repos pin the same vector, so neither drifts alone.
func TestSignatureMatchesTheBackendsVector(t *testing.T) {
	const want = "n2PEjNZZAve46EZclX6G2xBttbRwdz3mAx9TZwXrxosu8waHZbyfI9ufKTE2I1zKrwKHGn61ThiDjMX2zaLmAQ=="
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	header := Sign(key, "account-1", GrantConnectors, []byte(`{"sealed":true}`), time.Unix(1700000000, 0))
	if got := header.Get(HeaderSignature); got != want {
		t.Errorf("signature = %s, want %s", got, want)
	}
}

func TestBackendsOwnRequestIsToldFromAnAccounts(t *testing.T) {
	public, private := newKeys(t)

	caller, err := identify(public, SignOwn(private, testBody, testNow), testBody, testNow)
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	if caller != (Caller{Backend: true}) {
		t.Errorf("caller = %+v", caller)
	}

	// A request forwarded for an account does not become the backend's own
	// when the account is taken off it, nor the other way round.
	forwarded := Sign(private, "account-1", GrantConnectors, testBody, testNow)
	forwarded.Del(HeaderAccount)
	if _, err := identify(public, forwarded, testBody, testNow); err == nil {
		t.Error("an account's request passed for the backend's own")
	}
	own := SignOwn(private, testBody, testNow)
	own.Set(HeaderAccount, "account-1")
	if _, err := identify(public, own, testBody, testNow); err == nil {
		t.Error("the backend's own request passed for an account's")
	}
}

// The backend signs its own requests with its copy of this format too.
func TestOwnSignatureMatchesTheBackendsVector(t *testing.T) {
	const want = "cp9lFoLAWFthc7rPQp/wCb66apCRCM01qwqalhMVF5J/mI6wNmK9W/cri5+VBpIY726d82kAd8FBRrC2j1amCw=="
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	header := SignOwn(key, []byte(`{"sealed":true}`), time.Unix(1700000000, 0))
	if got := header.Get(HeaderSignature); got != want {
		t.Errorf("signature = %s, want %s", got, want)
	}
}
