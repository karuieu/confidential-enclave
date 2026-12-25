package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"

	"karui/enclave/internal/relay"
)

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

func TestFetchReadsOlderEncodings(t *testing.T) {
	const want = "Zażółć gęślą jaźń"
	latin2 := "Za\xbf\xf3\xb3\xe6 g\xea\xb6l\xb1 ja\xbc\xf1"
	windows1250 := "Za\xbf\xf3\xb3\xe6 g\xea\x9cl\xb9 ja\x9f\xf1"
	for name, page := range map[string]struct{ contentType, body string }{
		"named in the header": {"text/html; charset=iso-8859-2", "<p>" + latin2},
		"named in the page":   {"text/html", `<meta charset="windows-1250"><p>` + windows1250},
		"plain text":          {"text/plain; charset=windows-1250", windows1250},
		"UTF-8 unnamed":       {"text/html", "<p>" + strings.Repeat("word ", 400) + "</p><p>" + want},
	} {
		server := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", page.contentType)
			_, _ = w.Write([]byte(page.body))
		})
		got, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL})
		if err != nil || !strings.HasSuffix(got.Text, want) {
			t.Errorf("%s: text = %q (err %v), want it to end with %q", name, got.Text, err, want)
		}
	}
}

func TestFetchReadsAUTF8PageCutInsideACharacter(t *testing.T) {
	head := "<p>" + strings.Repeat("word ", 300) + "zażółć</p><script>"
	filler := strings.Repeat("a", fetchMaxBodyBytes-len(head)-1)
	server := page(t, "text/html", head+filler+"ż</script>")
	got, err := New(allowAnyAddr).Fetch(context.Background(), FetchRequest{URL: server.URL})
	if err != nil || !strings.HasSuffix(got.Text, "zażółć") || !got.Truncated {
		t.Errorf("text ends with %q, truncated = %v, err = %v", got.Text[max(0, len(got.Text)-20):], got.Truncated, err)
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
