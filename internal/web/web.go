// Package web answers what the answering model asks of the web: a search, the
// text of a page with its card, and the card's image. They carry words from the
// user's conversation, so they run here, where neither the Karui backend nor the host can read them,
// and nothing here logs them.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"karui/enclave/internal/relay"
)

const (
	searchEndpoint  = "https://api.search.brave.com/res/v1/llm/context"
	searchResults   = 10
	searchMaxTokens = 4096
	searchTimeout   = 30 * time.Second
	searchMaxBytes  = 4 << 20
	fetchTimeout    = 10 * time.Second
)

var (
	ErrSearchNotSetUp = errors.New("web search isn't set up")
	ErrSearchFailed   = errors.New("web search failed")
	ErrEmptyQuery     = errors.New("the search has no query")
)

type SearchRequest struct {
	Query string `json:"query"`
}

type SearchResult struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

type SearchResponse struct {
	Results []SearchResult `json:"results"`
}

type Client struct {
	search         *http.Client
	pages          *http.Client
	searchEndpoint string
	ecbRates       *ecbRatesCache
	weather        *weatherSources

	mu        sync.RWMutex
	searchKey string
}

// New takes the check every connection has to pass, after DNS.
func New(allowAddr func(netip.AddrPort) bool) *Client {
	return &Client{
		search:         &http.Client{Timeout: searchTimeout, Transport: relay.Transport(searchTimeout, allowAddr)},
		pages:          &http.Client{Timeout: fetchTimeout, Transport: relay.Transport(fetchTimeout, allowAddr), CheckRedirect: checkRedirect},
		searchEndpoint: searchEndpoint,
		ecbRates:       newECBRatesCache(ecbRatesAddress),
		weather:        newWeatherSources(nominatimAddress, metForecastAddress, nominatimInterval),
	}
}

// SetSearchKey takes the search provider's key. It is not in the image, which
// is public: the backend hands it over with the apps' secrets.
func (c *Client) SetSearchKey(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.searchKey = key
}

// Search asks the provider and keeps nothing. Its errors never carry the
// query or the provider's answer, which may repeat it.
func (c *Client) Search(ctx context.Context, request SearchRequest) (SearchResponse, error) {
	query := strings.TrimSpace(request.Query)
	if query == "" {
		return SearchResponse{}, ErrEmptyQuery
	}
	c.mu.RLock()
	key := c.searchKey
	c.mu.RUnlock()
	if key == "" {
		return SearchResponse{}, ErrSearchNotSetUp
	}
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, c.searchURL(query), nil)
	if err != nil {
		return SearchResponse{}, ErrSearchFailed
	}
	out.Header.Set("Accept", "application/json")
	out.Header.Set("X-Subscription-Token", key)
	response, err := c.search.Do(out)
	if err != nil {
		return SearchResponse{}, ErrSearchFailed
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return SearchResponse{}, ErrSearchFailed
	}
	return readSearchResults(response.Body)
}

func (c *Client) searchURL(query string) string {
	return fmt.Sprintf("%s?q=%s&count=%d&maximum_number_of_urls=%d&maximum_number_of_tokens=%d&enable_local=false",
		c.searchEndpoint, url.QueryEscape(query), searchResults, searchResults, searchMaxTokens)
}

func readSearchResults(body io.Reader) (SearchResponse, error) {
	var answer struct {
		Grounding struct {
			Generic []struct {
				Title    string   `json:"title"`
				URL      string   `json:"url"`
				Snippets []string `json:"snippets"`
			} `json:"generic"`
		} `json:"grounding"`
	}
	if err := json.NewDecoder(io.LimitReader(body, searchMaxBytes)).Decode(&answer); err != nil {
		return SearchResponse{}, ErrSearchFailed
	}
	results := make([]SearchResult, 0, len(answer.Grounding.Generic))
	for _, item := range answer.Grounding.Generic {
		results = append(results, SearchResult{Title: item.Title, URL: item.URL, Description: strings.Join(item.Snippets, "\n\n")})
	}
	return SearchResponse{Results: results}, nil
}
