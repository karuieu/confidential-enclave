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

	// A captured request stops working after this long. The link from the
	// backend to the enclave is not encrypted, so it can be captured.
	maxAge = 5 * time.Minute
)

var ErrUnsigned = errors.New("request carries no backend signature")

// Sign returns the headers the backend adds to a request it forwards.
func Sign(key ed25519.PrivateKey, account string, body []byte, now time.Time) http.Header {
	timestamp := strconv.FormatInt(now.Unix(), 10)
	signature := ed25519.Sign(key, message(account, timestamp, body))
	header := http.Header{}
	header.Set(HeaderAccount, account)
	header.Set(HeaderTime, timestamp)
	header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(signature))
	return header
}

// Account returns the account the backend vouches for. It returns
// ErrUnsigned when the request claims no signature at all, and another error
// when it claims one that does not hold.
func Account(key ed25519.PublicKey, header http.Header, body []byte, now time.Time) (string, error) {
	encoded := header.Get(HeaderSignature)
	if encoded == "" {
		return "", ErrUnsigned
	}
	account, timestamp := header.Get(HeaderAccount), header.Get(HeaderTime)
	if account == "" {
		return "", errors.New("signed request names no account")
	}
	signature, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(key, message(account, timestamp, body), signature) {
		return "", errors.New("backend signature is invalid")
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return "", fmt.Errorf("read signing time: %w", err)
	}
	if age := now.Sub(time.Unix(seconds, 0)); age > maxAge || age < -maxAge {
		return "", errors.New("backend signature is too old or from the future")
	}
	return account, nil
}

// message is what the signature covers. The fields are separated by newlines,
// which none of them can contain once the body is reduced to its hash.
func message(account, timestamp string, body []byte) []byte {
	hash := sha256.Sum256(body)
	return []byte(domain + "\n" + strconv.Quote(account) + "\n" + timestamp + "\n" + hex.EncodeToString(hash[:]))
}
