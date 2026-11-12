// Package backendauth lets the enclave tell requests the Karui backend
// forwarded for a signed-in account from requests sent by anyone else.
//
// The backend is trusted here only to say who is asking. It never sees what
// is asked: that part is sealed to the enclave by the user's browser.
package backendauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const (
	HeaderAccount   = "X-Karui-Account"
	HeaderTime      = "X-Karui-Time"
	HeaderSignature = "X-Karui-Signature"

	domain = "karui-enclave-backend-v1"
	// ownDomain keeps a request the backend makes for itself apart from one
	// it forwards, so no account can pass for the backend.
	ownDomain = "karui-enclave-backend-own-v1"

	// A captured request stops working after this long. The link from the
	// backend to the enclave is not encrypted, so it can be captured.
	maxAge = 5 * time.Minute
)

var ErrUnsigned = errors.New("request carries no backend signature")

// Caller is who the backend vouches for: a signed-in account, or itself.
type Caller struct {
	Account string
	Backend bool
}

// Sign returns the headers the backend adds to a request it forwards for an
// account.
func Sign(key ed25519.PrivateKey, account string, body []byte, now time.Time) http.Header {
	timestamp := strconv.FormatInt(now.Unix(), 10)
	header := signed(key, message(account, timestamp, body), timestamp)
	header.Set(HeaderAccount, account)
	return header
}

// SignOwn returns the headers of a request the backend makes for itself.
func SignOwn(key ed25519.PrivateKey, body []byte, now time.Time) http.Header {
	timestamp := strconv.FormatInt(now.Unix(), 10)
	return signed(key, ownMessage(timestamp, body), timestamp)
}

func signed(key ed25519.PrivateKey, message []byte, timestamp string) http.Header {
	header := http.Header{}
	header.Set(HeaderTime, timestamp)
	header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)))
	return header
}

// Identify returns who the backend vouches for. It returns ErrUnsigned when
// the request claims no signature at all, and another error when it claims
// one that does not hold. A request without an account is the backend's own.
func Identify(key ed25519.PublicKey, header http.Header, body []byte, now time.Time) (Caller, error) {
	encoded := header.Get(HeaderSignature)
	if encoded == "" {
		return Caller{}, ErrUnsigned
	}
	account, timestamp := header.Get(HeaderAccount), header.Get(HeaderTime)
	caller, signedMessage := Caller{Account: account}, message(account, timestamp, body)
	if account == "" {
		caller, signedMessage = Caller{Backend: true}, ownMessage(timestamp, body)
	}
	signature, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Caller{}, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(key, signedMessage, signature) {
		return Caller{}, errors.New("backend signature is invalid")
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return Caller{}, fmt.Errorf("read signing time: %w", err)
	}
	if age := now.Sub(time.Unix(seconds, 0)); age > maxAge || age < -maxAge {
		return Caller{}, errors.New("backend signature is too old or from the future")
	}
	return caller, nil
}

// message is what the signature covers. The fields are separated by newlines,
// which none of them can contain once the body is reduced to its hash.
func message(account, timestamp string, body []byte) []byte {
	hash := sha256.Sum256(body)
	return []byte(domain + "\n" + strconv.Quote(account) + "\n" + timestamp + "\n" + hex.EncodeToString(hash[:]))
}

func ownMessage(timestamp string, body []byte) []byte {
	hash := sha256.Sum256(body)
	return []byte(ownDomain + "\n" + timestamp + "\n" + hex.EncodeToString(hash[:]))
}
