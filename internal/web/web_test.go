package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"karui/enclave/internal/relay"
)

func allowAnyAddr(netip.AddrPort) bool { return true }

func serve(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func page(t *testing.T, contentType, body string) *httptest.Server {
	t.Helper()
	return serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(body))
	})
}

func searchClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	client := New(allowAnyAddr)
	client.searchEndpoint = serve(t, handler).URL + "/res/v1/llm/context"
	client.SetSearchKey("test-key")
	return client
}

func TestSearchAsksTheProviderAndKeepsItsPassages(t *testing.T) {
	query := "Go & PostgreSQL + transactions?"
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/res/v1/llm/context" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		for name, want := range map[string]string{
			"q": query, "count": "10", "maximum_number_of_urls": "10", "maximum_number_of_tokens": "4096", "enable_local": "false",
		} {
			if got := r.URL.Query().Get(name); got != want {
				t.Errorf("parameter %s = %q, want %q", name, got, want)
			}
		}
		if r.Header.Get("X-Subscription-Token") != "test-key" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("headers = %v", r.Header)
		}
		_, _ = io.WriteString(w, `{"grounding":{"generic":[
			{"title":"Transactions","url":"https://example.com/t","snippets":["First.","Second."]},
			{"title":"Guide","url":"https://example.com/g","snippets":["Third."]}]}}`)
	})
	got, err := client.Search(context.Background(), SearchRequest{Query: " " + query + " "})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	want := []SearchResult{
		{Title: "Transactions", URL: "https://example.com/t", Description: "First.\n\nSecond."},
		{Title: "Guide", URL: "https://example.com/g", Description: "Third."},
	}
	if !reflect.DeepEqual(got.Results, want) {
		t.Errorf("results = %#v", got.Results)
	}
}

func TestSearchWithoutResultsIsAnEmptyListForTheApp(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) })
	got, err := client.Search(context.Background(), SearchRequest{Query: "q"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(got)
	if string(encoded) != `{"results":[]}` {
		t.Errorf("encoded = %s", encoded)
	}
}

func TestSearchNeedsAQueryAndAKey(t *testing.T) {
	client := New(allowAnyAddr)
	if _, err := client.Search(context.Background(), SearchRequest{Query: "q"}); !errors.Is(err, ErrSearchNotSetUp) {
		t.Errorf("without a key: %v", err)
	}
	client.SetSearchKey("key")
	if _, err := client.Search(context.Background(), SearchRequest{Query: "  "}); !errors.Is(err, ErrEmptyQuery) {
		t.Errorf("without a query: %v", err)
	}
}

func TestSearchErrorsDoNotRepeatTheQuery(t *testing.T) {
	const secret = "private-query"
	for name, handler := range map[string]http.HandlerFunc{
		"refused":      func(w http.ResponseWriter, _ *http.Request) { http.Error(w, secret, http.StatusForbidden) },
		"invalid JSON": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{"+secret) },
	} {
		_, err := searchClient(t, handler).Search(context.Background(), SearchRequest{Query: secret})
		if !errors.Is(err, ErrSearchFailed) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	client := searchClient(t, func(http.ResponseWriter, *http.Request) {})
	client.searchEndpoint = "http://127.0.0.1:1/" + secret
	if _, err := client.Search(context.Background(), SearchRequest{Query: secret}); !errors.Is(err, ErrSearchFailed) || strings.Contains(err.Error(), secret) {
		t.Errorf("unreachable: err = %v", err)
	}
}

// The guard runs before the connection, so none of these needs the network.
func TestFetchRefusesAddressesOutsideThePublicWeb(t *testing.T) {
	client := New(relay.IsPublicWeb)
	for _, address := range []string{
		"",
		"ftp://example.com/file",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"http://user:pass@example.com/",
		"https://" + strings.Repeat("a", fetchMaxURLChars) + ".com/",
		"http://localhost/",
		"http://127.0.0.1/",
		"http://[::1]/",
		"http://10.0.0.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://1.1.1.1:8080/",
	} {
		if _, err := client.Fetch(context.Background(), FetchRequest{URL: address}); !errors.Is(err, ErrFetchBlocked) {
			t.Errorf("Fetch(%q) error = %v, want ErrFetchBlocked", address, err)
		}
	}
}

func TestFetchChecksEveryRedirect(t *testing.T) {
	reached := false
	server := serve(t, func(w http.ResponseWriter, r *http.Request) {
		reached = true
		http.Redirect(w, r, "http://[::1]/admin", http.StatusFound)
	})
	client := New(func(ap netip.AddrPort) bool { return ap.Addr().Is4() })
	if _, err := client.Fetch(context.Background(), FetchRequest{URL: server.URL}); !reached || !errors.Is(err, ErrFetchBlocked) {
		t.Fatalf("reached = %v, error = %v, want the redirect target blocked", reached, err)
	}
}

func TestFetchRefusesARedirectCarryingCredentials(t *testing.T) {
	var server *httptest.Server
	server = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			t.Error("the redirect was followed")
		}
		http.Redirect(w, r, "http://user:pass@"+server.Listener.Addr().String()+"/target", http.StatusFound)
	})
	if _, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL}); !errors.Is(err, ErrFetchBlocked) {
		t.Errorf("error = %v, want ErrFetchBlocked", err)
	}
}

func TestFetchExtractsReadableText(t *testing.T) {
	const html = `<!doctype html><html><head><title> Release &amp; notes </title><style>body{color:red}</style>
<script>var secret = "drop me";</script></head>
<body><nav><a href="/">Home</a> <a href="/docs">Docs</a></nav>
<main><h1>Version 2.0</h1>
<p>The new   release
 is <b>faster</b> and <em>smaller</em>.</p>
<ul><li>First change</li><li>Second change</li></ul>
<pre>func main() {
    run()
}</pre>
<table><tr><td>Name</td><td>Size</td></tr></table>
<svg><title>icon</title></svg></main>
<footer>Copyright</footer></body></html>`
	server := page(t, "text/html; charset=utf-8", html)
	got, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL + "/notes#top"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got.Title != "Release & notes" || got.URL != server.URL+"/notes" {
		t.Errorf("title = %q, url = %q", got.Title, got.URL)
	}
	for _, want := range []string{"# Version 2.0", "The new release is faster and smaller.", "- First change\n- Second change", "func main() {\n    run()\n}", "Name Size"} {
		if !strings.Contains(got.Text, want) {
			t.Errorf("text is missing %q:\n%s", want, got.Text)
		}
	}
	for _, unwanted := range []string{"drop me", "color:red", "Home", "Copyright", "icon", "\n\n\n"} {
		if strings.Contains(got.Text, unwanted) {
			t.Errorf("text contains %q:\n%s", unwanted, got.Text)
		}
	}
}

func TestFetchPassesPlainTextThrough(t *testing.T) {
	server := page(t, "text/plain; charset=utf-8", "line one\n  line two\n")
	got, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL})
	if err != nil || got.Text != "line one\n  line two\n" || got.Truncated {
		t.Errorf("got %+v, err = %v", got, err)
	}
}

func TestFetchRefusesBinaryContent(t *testing.T) {
	server := page(t, "application/pdf", "%PDF-1.7")
	if _, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL}); !errors.Is(err, ErrFetchUnsupported) {
		t.Fatalf("error = %v, want ErrFetchUnsupported", err)
	}
}

func TestFetchCutsLongPages(t *testing.T) {
	server := page(t, "text/plain", strings.Repeat("ż", fetchMaxBodyBytes))
	got, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Truncated || utf8.RuneCountInString(got.Text) != fetchMaxTextChars || !utf8.ValidString(got.Text) {
		t.Errorf("truncated = %v, runes = %d", got.Truncated, utf8.RuneCountInString(got.Text))
	}
}

func TestFetchErrorsLeaveTheAddressOut(t *testing.T) {
	missing := serve(t, http.NotFound)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	client := New(allowAnyAddr)
	_, err := client.Fetch(context.Background(), FetchRequest{URL: missing.URL + "/secret-path"})
	if !errors.Is(err, ErrFetchPageStatus) || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("missing page: %v", err)
	}
	if _, err = client.Fetch(context.Background(), FetchRequest{URL: closed.URL + "/secret-path"}); err != ErrFetchFailed {
		t.Errorf("closed server: %v, want exactly ErrFetchFailed", err)
	}
}
