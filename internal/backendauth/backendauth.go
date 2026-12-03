// Package backendauth verifies the backend's claims about the caller and its grant.
// The backend signs the metadata and ciphertext without seeing the contents that the browser sealed.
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
	// HeaderCallFailed lets the backend refund a failed search without opening the sealed reply.
	HeaderCallFailed = "X-Karui-Call-Failed"

	// ownDomain keeps account signatures from authorizing backend-only requests.
	ownDomain = "karui-enclave-backend-own-v1"

	// Signatures expire to limit replay on the backend's unencrypted transport.
	maxAge = 5 * time.Minute
)

// Grant authorizes a category of calls. The enclave checks it against the decrypted method.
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

// Sign authenticates an account request and its grant.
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

// Identify verifies the headers and returns ErrUnsigned if the signature is absent.
// Call BodyMatches before using the body.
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

// Quoting the account ID preserves the boundaries of the newline-delimited fields.
func message(domain, account, timestamp, hash string) []byte {
	return []byte(domain + "\n" + strconv.Quote(account) + "\n" + timestamp + "\n" + hash)
}

func ownMessage(timestamp, hash string) []byte {
	return []byte(ownDomain + "\n" + timestamp + "\n" + hash)
}
