// Package backendauth lets the enclave tell requests the Karui backend
// forwarded for a signed-in account from requests sent by anyone else.
//
// The backend is trusted here only to say who is asking and what it allowed.
// It never sees what is asked: that part is sealed to the enclave by the
// user's browser.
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
	HeaderGrant     = "X-Karui-Grant"
	// HeaderBody carries the SHA-256 of the body, so the signature can be
	// checked before the body is read.
	HeaderBody = "X-Karui-Body-Sha256"
	// HeaderCallFailed tells the backend that a search did not run, so it
	// gives the allowance back. It is the only thing a reply says in the clear.
	HeaderCallFailed = "X-Karui-Call-Failed"

	// ownDomain keeps a request the backend makes for itself apart from one
	// it forwards, so no account can pass for the backend.
	ownDomain = "karui-enclave-backend-own-v1"

	// A captured request stops working after this long. The link from the
	// backend to the enclave is not encrypted, so it can be captured.
	maxAge = 5 * time.Minute
)

// Grant is what the backend allowed a request to do. The sealed call inside
// is hidden from the backend, so the enclave holds the call to its grant: an
// account on the free plan cannot pass a connector call off as a search.
type Grant string

const (
	GrantConnectors Grant = "connectors"
	GrantSession    Grant = "session"
	GrantSearch     Grant = "search"
	GrantFetch      Grant = "fetch"
)

var grantDomains = map[Grant]string{
	GrantConnectors: "karui-enclave-backend-v1",
	GrantSession:    "karui-enclave-backend-session-v1",
	GrantSearch:     "karui-enclave-backend-search-v1",
	GrantFetch:      "karui-enclave-backend-fetch-v1",
}

var ErrUnsigned = errors.New("request carries no backend signature")

// Caller is who the backend vouches for: a signed-in account with what it may
// do, or the backend itself.
type Caller struct {
	Account string
	Grant   Grant
	Backend bool
}

// Sign returns the headers the backend adds to a request it forwards for an
// account.
func Sign(key ed25519.PrivateKey, account string, grant Grant, body []byte, now time.Time) http.Header {
	timestamp, hash := strconv.FormatInt(now.Unix(), 10), bodyHash(body)
	header := signed(key, message(grantDomains[grant], account, timestamp, hash), timestamp, hash)
	header.Set(HeaderAccount, account)
	header.Set(HeaderGrant, string(grant))
	return header
}

// SignOwn returns the headers of a request the backend makes for itself.
func SignOwn(key ed25519.PrivateKey, body []byte, now time.Time) http.Header {
	timestamp, hash := strconv.FormatInt(now.Unix(), 10), bodyHash(body)
	return signed(key, ownMessage(timestamp, hash), timestamp, hash)
}

func signed(key ed25519.PrivateKey, message []byte, timestamp, hash string) http.Header {
	header := http.Header{}
	header.Set(HeaderTime, timestamp)
	header.Set(HeaderBody, hash)
	header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)))
	return header
}

// Identify returns who the backend vouches for, from the headers alone, so a
// stranger's body is never read at full size. The caller still has to check
// the body with BodyMatches. It returns ErrUnsigned when the request claims no
// signature at all, and another error when it claims one that does not hold. A
// request without an account is the backend's own.
func Identify(key ed25519.PublicKey, header http.Header, now time.Time) (Caller, error) {
	encoded := header.Get(HeaderSignature)
	if encoded == "" {
		return Caller{}, ErrUnsigned
	}
	caller, signedMessage, err := claim(header)
	if err != nil {
		return Caller{}, err
	}
	signature, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Caller{}, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(key, signedMessage, signature) {
		return Caller{}, errors.New("backend signature is invalid")
	}
	seconds, err := strconv.ParseInt(header.Get(HeaderTime), 10, 64)
	if err != nil {
		return Caller{}, fmt.Errorf("read signing time: %w", err)
	}
	if age := now.Sub(time.Unix(seconds, 0)); age > maxAge || age < -maxAge {
		return Caller{}, errors.New("backend signature is too old or from the future")
	}
	return caller, nil
}

// BodyMatches says whether the body is the one the signature covers.
func BodyMatches(header http.Header, body []byte) bool {
	return header.Get(HeaderBody) == bodyHash(body)
}

// claim reads who the headers say is asking and the message that has to be
// signed for it to be true.
func claim(header http.Header) (Caller, []byte, error) {
	account, timestamp, hash := header.Get(HeaderAccount), header.Get(HeaderTime), header.Get(HeaderBody)
	if account == "" {
		return Caller{Backend: true}, ownMessage(timestamp, hash), nil
	}
	grant := Grant(header.Get(HeaderGrant))
	domain, known := grantDomains[grant]
	if !known {
		return Caller{}, nil, errors.New("unknown grant")
	}
	return Caller{Account: account, Grant: grant}, message(domain, account, timestamp, hash), nil
}

func bodyHash(body []byte) string {
	hash := sha256.Sum256(body)
	return hex.EncodeToString(hash[:])
}

// message is what the signature covers. The headers are attacker-controlled
// here, but a newline cannot travel in one, so the fields stay apart.
func message(domain, account, timestamp, hash string) []byte {
	return []byte(domain + "\n" + strconv.Quote(account) + "\n" + timestamp + "\n" + hash)
}

func ownMessage(timestamp, hash string) []byte {
	return []byte(ownDomain + "\n" + timestamp + "\n" + hash)
}
