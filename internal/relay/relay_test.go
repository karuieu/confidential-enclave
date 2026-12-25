package relay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func tlsServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return server
}

// The test server's certificate is trusted through its own transport, which
// skips the address check.
func relayFor(server *httptest.Server) *Relay {
	return &Relay{client: newClient(server.Client().Transport)}
}

func TestRefusesAddressesOutsideThePublicWeb(t *testing.T) {
	relay := New(IsPublicHTTPS)
	for _, address := range []string{
		"",
		"http://example.com/mcp",
		"ftp://example.com/",
		"https://user:pass@example.com/mcp",
		"https://" + strings.Repeat("a", maxURLChars) + ".com/",
		"https://127.0.0.1/mcp",
		"https://[::1]/mcp",
		"https://10.0.0.1/mcp",
		"https://169.254.169.254/latest/meta-data/",
		"https://1.1.1.1:8443/mcp",
		"https://1.1.1.1:80/mcp",
	} {
		if _, err := relay.Forward(context.Background(), Request{URL: address}); !errors.Is(err, ErrBlocked) {
			t.Errorf("Forward(%q) error = %v, want ErrBlocked", address, err)
		}
	}
}

func TestRefusesLoopbackServer(t *testing.T) {
	server := tlsServer(t, func(http.ResponseWriter, *http.Request) {
		t.Error("the relay reached a loopback server")
	})
	if _, err := New(IsPublicHTTPS).Forward(context.Background(), Request{URL: server.URL}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("error = %v, want ErrBlocked", err)
	}
}

func TestPassesOnlyMCPHeaders(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	var got http.Header
	var body string
	server := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Mcp-Session-Id", "session-1")
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource"`)
		_, _ = w.Write([]byte("data: {}\n\n"))
	})

	reply, err := relayFor(server).Forward(context.Background(), Request{
		URL: server.URL + "/mcp",
		Headers: map[string]string{
			"authorization":        "Bearer token",
			"Content-Type":         "application/json",
			"MCP-Protocol-Version": "2025-06-18",
			"Cookie":               "session=stolen",
			"X-Forwarded-For":      "10.0.0.1",
		},
		Body: call,
	})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}

	if got.Get("Authorization") != "Bearer token" || got.Get("Mcp-Protocol-Version") != "2025-06-18" {
		t.Errorf("MCP headers missing: %v", got)
	}
	for _, name := range []string{"Cookie", "X-Forwarded-For"} {
		if got.Get(name) != "" {
			t.Errorf("%s reached the server", name)
		}
	}
	if got.Get("User-Agent") != UserAgent {
		t.Errorf("User-Agent = %q", got.Get("User-Agent"))
	}
	if body != call {
		t.Errorf("body = %q", body)
	}
	if reply.Status != http.StatusOK || reply.SessionID != "session-1" || reply.ContentType != "text/event-stream" ||
		!strings.Contains(reply.WWWAuthenticate, "resource_metadata") || reply.Body != "data: {}\n\n" {
		t.Errorf("reply = %+v", reply)
	}
}

func TestHandsRedirectsBack(t *testing.T) {
	server := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal" {
			t.Error("the relay followed a redirect")
		}
		http.Redirect(w, r, "/internal", http.StatusTemporaryRedirect)
	})
	reply, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL + "/mcp"})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if reply.Status != http.StatusTemporaryRedirect {
		t.Errorf("status = %d, want 307", reply.Status)
	}
}

func TestAllowsOnlyMCPMethods(t *testing.T) {
	server := tlsServer(t, func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.ContentLength > 0 {
			t.Error("a GET carried a body")
		}
	})
	for _, method := range []string{"", http.MethodPost, http.MethodGet, http.MethodDelete} {
		if _, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL, Method: method, Body: "{}"}); err != nil {
			t.Errorf("%q: %v", method, err)
		}
	}
	for _, method := range []string{http.MethodPut, http.MethodPatch, "CONNECT", "post"} {
		if _, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL, Method: method}); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%q error = %v, want ErrInvalidRequest", method, err)
		}
	}
}

func TestAnswerInAStreamLeftOpenComesBackAtOnce(t *testing.T) {
	const answer = `data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}` + "\n\n"
	server := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","method":"notifications/progress"}` + "\n\n"))
		_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":7,"method":"ping"}` + "\n\n"))
		_, _ = w.Write([]byte(answer))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	started := time.Now()
	reply, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL, Body: `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if !strings.HasSuffix(reply.Body, answer) {
		t.Errorf("body = %q", reply.Body)
	}
	if waited := time.Since(started); waited > timeout/2 {
		t.Errorf("waited %s for a stream that stayed open", waited)
	}
}

func TestStreamThatEndsWithoutTheAnswerIsReturnedWhole(t *testing.T) {
	const stream = `data: {"jsonrpc":"2.0","id":1,"result":{}}` + "\n\n" + "data: unfinished"
	server := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(stream))
	})
	reply, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL, Body: `{"id":2}`})
	if err != nil || reply.Body != stream {
		t.Errorf("reply = %q, err = %v", reply.Body, err)
	}
}

func TestAnswerAboveTheLimitIsRefusedNotCut(t *testing.T) {
	size := maxReplyBytes
	server := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", size)))
	})
	reply, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL})
	if err != nil || len(reply.Body) != maxReplyBytes {
		t.Fatalf("at the limit: %d bytes, err = %v", len(reply.Body), err)
	}
	size = maxReplyBytes + 1
	if _, err := relayFor(server).Forward(context.Background(), Request{URL: server.URL}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("above the limit: err = %v, want ErrTooLarge", err)
	}
}

func TestHeadersAboveTheLimitAreRefused(t *testing.T) {
	size := maxReplyHeaderBytes / 2
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", strings.Repeat("a", size))
	}))
	t.Cleanup(server.Close)
	client := newClient(Transport(timeout, func(netip.AddrPort) bool { return true }))
	res, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("below the limit: %v", err)
	}
	res.Body.Close()
	size = 2 * maxReplyHeaderBytes
	if res, err := client.Get(server.URL); err == nil {
		res.Body.Close()
		t.Error("headers above the limit were accepted")
	}
}

func TestOnlyPublicAddressesPass(t *testing.T) {
	for want, addresses := range map[bool][]string{
		true: {
			"1.1.1.1",
			"9.255.255.255",
			"100.63.255.255",
			"100.128.0.1",
			"172.32.0.1",
			"192.0.1.1",
			"192.88.98.1",
			"198.17.255.255",
			"198.20.0.1",
			"223.255.255.254",
			"::ffff:8.8.8.8",
			"2001:200::1",
			"2001:4860:4860::8888",
			"2003::1",
			"2606:4700:4700::1111",
			"2a00:1450:4001::200e",
		},
		false: {
			"0.0.0.0",
			"10.0.0.1",
			"100.64.0.1",
			"127.0.0.1",
			"169.254.169.254",
			"172.16.0.1",
			"192.0.0.1",
			"192.0.2.1",
			"192.88.99.1",
			"192.168.0.1",
			"198.18.0.1",
			"198.51.100.1",
			"203.0.113.1",
			"224.0.0.1",
			"240.0.0.1",
			"255.255.255.255",
			"::",
			"::1",
			"::10.0.0.1",
			"::ffff:10.0.0.1",
			"64:ff9b::10.0.0.1",
			"64:ff9b::8.8.8.8",
			"64:ff9b:1::10.0.0.1",
			"100::1",
			"2001::1",
			"2001:2::1",
			"2001:db8::1",
			"2002:a00:1::",
			"2002:a00:1::%eth0",
			"3fff::1",
			"5f00::1",
			"fc00::1",
			"fd00::1",
			"fe80::1",
			"fec0::1",
			"ff02::1",
		},
	} {
		for _, address := range addresses {
			ap := netip.AddrPortFrom(netip.MustParseAddr(address), httpsPort)
			if IsPublicHTTPS(ap) != want || IsPublicWeb(ap) != want {
				t.Errorf("%s: IsPublicHTTPS = %v, IsPublicWeb = %v, want %v", address, IsPublicHTTPS(ap), IsPublicWeb(ap), want)
			}
		}
	}
}

func TestPublicWebAllowsPlainHTTPToo(t *testing.T) {
	for address, want := range map[string]bool{
		"8.8.8.8:80":      true,
		"8.8.8.8:443":     true,
		"8.8.8.8:8080":    false,
		"10.0.0.1:80":     false,
		"127.0.0.1:443":   false,
		"169.254.1.1:80":  false,
		"100.64.0.1:443":  false,
		"[::1]:443":       false,
		"172.16.0.1:443":  false,
		"198.18.0.1:443":  false,
		"240.0.0.1:443":   false,
		"192.168.0.1:443": false,
	} {
		if got := IsPublicWeb(netip.MustParseAddrPort(address)); got != want {
			t.Errorf("IsPublicWeb(%s) = %v, want %v", address, got, want)
		}
	}
	if IsPublicHTTPS(netip.MustParseAddrPort("8.8.8.8:80")) {
		t.Error("connector calls went to plain http")
	}
}
