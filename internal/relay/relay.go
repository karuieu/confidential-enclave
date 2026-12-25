package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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
	// Headers come back outside maxReplyBytes, and Go's own limit is 10 MB.
	maxReplyHeaderBytes = 256 << 10
	httpPort            = 80
	httpsPort           = 443
	// UserAgent names Karui to every server the enclave calls.
	UserAgent = "Karui/1.0 (+https://karui.eu)"
)

// The app shows these messages to the user as they are.
var (
	ErrBlocked        = errors.New("Karui only connects to public https addresses.")
	ErrUnreachable    = errors.New("Couldn't reach the server.")
	ErrTimeout        = errors.New("The server took too long to answer.")
	ErrInvalidRequest = errors.New("That request isn't valid.")
	ErrTooLarge       = errors.New("The server's answer was too large.")
)

// Request and Response use the browser connector frame's wire format.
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

// Cookies, Host and forwarding headers never pass.
var passedHeaders = map[string]bool{
	"Accept":               true,
	"Authorization":        true,
	"Content-Type":         true,
	"Last-Event-Id":        true,
	"Mcp-Protocol-Version": true,
	"Mcp-Session-Id":       true,
	"Prefer":               true,
}

// Every public IPv6 address comes from this range. The ones that carry an IPv4
// address for a NAT64 gateway (64:ff9b::/96, 64:ff9b:1::/48) lie outside it.
var publicIPv6 = netip.MustParsePrefix("2000::/3")

// Ranges that the checks in isPublic let through but that never hold a public
// server (the IANA special-purpose address registries).
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), // Teredo, which carries an IPv4 address, among others
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4, which carries an IPv4 address
	netip.MustParsePrefix("3fff::/20"),
}

// IsPublicHTTPS restricts connector requests to public addresses on port 443.
func IsPublicHTTPS(ap netip.AddrPort) bool {
	return ap.Port() == httpsPort && isPublic(ap.Addr())
}

// IsPublicWeb also lets web pages be read over plain http.
func IsPublicWeb(ap netip.AddrPort) bool {
	return (ap.Port() == httpPort || ap.Port() == httpsPort) && isPublic(ap.Addr())
}

func isPublic(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is6() && !publicIPv6.Contains(addr) {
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
	return &Relay{client: newClient(Transport(timeout, allowAddr))}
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

// Transport checks the address used for each connection after DNS resolution.
func Transport(timeout time.Duration, allowAddr func(netip.AddrPort) bool) *http.Transport {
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
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: maxReplyHeaderBytes,
		MaxIdleConns:           10,
		IdleConnTimeout:        30 * time.Second,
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
	body, err := readReply(res, requestID(request.Body))
	if err != nil {
		return Response{}, err
	}
	return Response{
		Status:          res.StatusCode,
		ContentType:     res.Header.Get("Content-Type"),
		SessionID:       res.Header.Get("Mcp-Session-Id"),
		WWWAuthenticate: res.Header.Get("WWW-Authenticate"),
		Body:            string(body),
	}, nil
}

func requestID(body string) json.RawMessage {
	var call struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal([]byte(body), &call) != nil {
		return nil
	}
	return call.ID
}

func readReply(res *http.Response, id json.RawMessage) ([]byte, error) {
	limited := io.LimitReader(res.Body, maxReplyBytes+1)
	var body []byte
	var err error
	if id != nil && strings.Contains(res.Header.Get("Content-Type"), "text/event-stream") {
		body, err = readUntilAnswer(limited, id)
	} else {
		body, err = io.ReadAll(limited)
	}
	if err != nil {
		return nil, sendError(err)
	}
	if len(body) > maxReplyBytes {
		return nil, ErrTooLarge
	}
	return body, nil
}

// An MCP server may leave its event stream open after sending the matching reply.
func readUntilAnswer(stream io.Reader, id json.RawMessage) ([]byte, error) {
	reader := bufio.NewReader(stream)
	var body, data []byte
	for {
		line, err := reader.ReadBytes('\n')
		body = append(body, line...)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		text := bytes.TrimRight(line, "\r\n")
		if value, isData := bytes.CutPrefix(text, []byte("data:")); isData {
			data = append(data, bytes.TrimPrefix(value, []byte(" "))...)
			data = append(data, '\n')
		}
		if len(text) == 0 {
			if answers(data, id) {
				return body, nil
			}
			data = data[:0]
		}
		if err != nil {
			return body, nil
		}
	}
}

func answers(data []byte, id json.RawMessage) bool {
	var message struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &message) != nil {
		return false
	}
	return bytes.Equal(message.ID, id) && (message.Result != nil || message.Error != nil)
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
	out.Header.Set("User-Agent", UserAgent)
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

// Omit the target address from errors because it can contain private request data.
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
