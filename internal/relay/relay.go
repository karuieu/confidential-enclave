// Package relay sends a connector's request to its server from inside the
// enclave. The request carries the user's token and words from their
// conversation, so nothing here logs it.
package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	// The image has no certificate store, so the roots come with the program
	// and are pinned by go.sum like the rest of it.
	_ "golang.org/x/crypto/x509roots/fallback"
)

const (
	timeout       = 60 * time.Second
	maxURLChars   = 2048
	maxReplyBytes = 4 << 20
	httpsPort     = 443
	userAgent     = "Karui/1.0 (+https://karui.eu)"
)

// The app shows these messages to the user as they are.
var (
	ErrBlocked        = errors.New("Karui only connects to public https addresses.")
	ErrUnreachable    = errors.New("Couldn't reach the server.")
	ErrTimeout        = errors.New("The server took too long to answer.")
	ErrInvalidRequest = errors.New("That request isn't valid.")
)

// Request and Response have the shape the browser's connector frame uses, so
// the app treats every route alike.
type Request struct {
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type Response struct {
	Status          int    `json:"status"`
	ContentType     string `json:"content_type"`
	SessionID       string `json:"session_id,omitempty"`
	WWWAuthenticate string `json:"www_authenticate,omitempty"`
	Body            string `json:"body"`
}

// Only what an MCP client and an OAuth sign-in send. Cookies, Host and
// forwarding headers never pass.
var passedHeaders = map[string]bool{
	"Accept":               true,
	"Authorization":        true,
	"Content-Type":         true,
	"Last-Event-Id":        true,
	"Mcp-Protocol-Version": true,
	"Mcp-Session-Id":       true,
}

// Ranges that IsGlobalUnicast and IsPrivate let through but that never hold a
// public server.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IsPublicHTTPS keeps the enclave from becoming a way into its host's
// network: loopback, private ranges, link-local and other ports are refused.
func IsPublicHTTPS(ap netip.AddrPort) bool {
	if ap.Port() != httpsPort {
		return false
	}
	addr := ap.Addr().Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

type Relay struct {
	client *http.Client
}

func New(allowAddr func(netip.AddrPort) bool) *Relay {
	return &Relay{client: newClient(transport(allowAddr))}
}

// A redirect goes back to the caller like any other answer: following it
// would send the token to an address the caller did not name.
func newClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// The check runs at dial time, after DNS, for every connection, so a name
// that resolves to an internal address is refused too.
func transport(allowAddr func(netip.AddrPort) bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !allowAddr(ap) {
				return ErrBlocked
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
}

func (r *Relay) Forward(ctx context.Context, request Request) (Response, error) {
	out, err := outgoing(ctx, request)
	if err != nil {
		return Response{}, err
	}
	res, err := r.client.Do(out)
	if err != nil {
		return Response{}, sendError(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxReplyBytes))
	if err != nil {
		return Response{}, sendError(err)
	}
	return Response{
		Status:          res.StatusCode,
		ContentType:     res.Header.Get("Content-Type"),
		SessionID:       res.Header.Get("Mcp-Session-Id"),
		WWWAuthenticate: res.Header.Get("WWW-Authenticate"),
		Body:            string(body),
	}, nil
}

func outgoing(ctx context.Context, request Request) (*http.Request, error) {
	target, err := targetURL(request.URL)
	if err != nil {
		return nil, err
	}
	method := request.Method
	if method == "" {
		method = http.MethodPost
	}
	var body io.Reader
	switch method {
	case http.MethodPost:
		body = strings.NewReader(request.Body)
	case http.MethodGet, http.MethodDelete:
	default:
		return nil, ErrInvalidRequest
	}
	out, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	for name, value := range request.Headers {
		if passedHeaders[http.CanonicalHeaderKey(name)] {
			out.Header.Set(name, value)
		}
	}
	out.Header.Set("User-Agent", userAgent)
	return out, nil
}

func targetURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxURLChars {
		return "", ErrBlocked
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return "", ErrBlocked
	}
	u.Fragment = ""
	return u.String(), nil
}

// The client's own errors carry the address, which must not leave the enclave
// in an error message.
func sendError(err error) error {
	var urlErr *url.Error
	switch {
	case errors.Is(err, ErrBlocked):
		return ErrBlocked
	case errors.As(err, &urlErr) && urlErr.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return ErrTimeout
	default:
		return ErrUnreachable
	}
}
