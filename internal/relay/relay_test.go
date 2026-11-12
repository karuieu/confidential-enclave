package relay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	if got.Get("User-Agent") != userAgent {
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
