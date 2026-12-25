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

func TestSearchDoesNotFollowARedirect(t *testing.T) {
	client := searchClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			t.Errorf("the redirect was followed with the key %q", r.Header.Get("X-Subscription-Token"))
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	if _, err := client.Search(context.Background(), SearchRequest{Query: "q"}); !errors.Is(err, ErrSearchFailed) {
		t.Errorf("err = %v, want ErrSearchFailed", err)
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
