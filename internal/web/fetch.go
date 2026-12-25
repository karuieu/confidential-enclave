package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/net/html/charset"

	"karui/enclave/internal/relay"
)

const (
	fetchMaxURLChars  = 2048
	fetchMaxBodyBytes = 2 << 20
	fetchMaxTextChars = 12_000
	fetchMaxRedirects = 5
)

// Return these errors to the model because the HTTP client's errors contain the target URL.
var (
	ErrFetchBlocked     = errors.New("this address can't be opened")
	ErrFetchFailed      = errors.New("the page didn't respond")
	ErrFetchUnsupported = errors.New("the page isn't HTML or text")
	ErrFetchPageStatus  = errors.New("the page answered with an error")
	ErrFetchNotImage    = errors.New("the address isn't a JPEG, PNG or WebP image under 1 MB")
	ErrFetchNoRate      = errors.New("the ECB publishes no reference rate for that currency or amount")
	ErrFetchNoPlace     = errors.New("no place with that name was found")
)

type FetchRequest struct {
	URL string `json:"url"`
}

type FetchResponse struct {
	// URL is the address after redirects.
	URL       string `json:"url"`
	Title     string `json:"title"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
	// Card is what the app shows under the answer.
	Card *PageCard `json:"card,omitempty"`
}

func checkRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= fetchMaxRedirects {
		return ErrFetchFailed
	}
	return checkFetchURL(request.URL)
}

func checkFetchURL(address *url.URL) error {
	if (address.Scheme != "http" && address.Scheme != "https") || address.User != nil || address.Hostname() == "" {
		return ErrFetchBlocked
	}
	return nil
}

func (c *Client) Fetch(ctx context.Context, request FetchRequest) (FetchResponse, error) {
	address, err := parseFetchURL(request.URL)
	if err != nil {
		return FetchResponse{}, err
	}
	if site := siteFor(address); site != nil {
		return site.read(ctx, c, address)
	}
	return c.fetchPage(ctx, address)
}

func parseFetchURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > fetchMaxURLChars {
		return nil, ErrFetchBlocked
	}
	address, err := url.Parse(raw)
	if err != nil {
		return nil, ErrFetchBlocked
	}
	if err := checkFetchURL(address); err != nil {
		return nil, err
	}
	address.Fragment = ""
	return address, nil
}

func (c *Client) fetchPage(ctx context.Context, address *url.URL) (FetchResponse, error) {
	response, err := c.get(ctx, address.String(), "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5")
	if err != nil {
		return FetchResponse{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, fetchMaxBodyBytes))
	if err != nil {
		return FetchResponse{}, ErrFetchFailed
	}
	bodyCut := len(body) == fetchMaxBodyBytes
	if bodyCut {
		body = withoutCutRune(body)
	}
	title, text, preview, err := readablePage(response.Header.Get("Content-Type"), body)
	if err != nil {
		return FetchResponse{}, err
	}
	text, cut := truncateRunes(strings.ToValidUTF8(text, ""), fetchMaxTextChars)
	title = strings.ToValidUTF8(title, "")
	return FetchResponse{
		URL:       response.Request.URL.String(),
		Title:     title,
		Text:      text,
		Truncated: cut || bodyCut,
		Card:      preview.card(title, response.Request.URL),
	}, nil
}

func (c *Client) get(ctx context.Context, address, accept string) (*http.Response, error) {
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, ErrFetchFailed
	}
	out.Header.Set("User-Agent", relay.UserAgent)
	out.Header.Set("Accept", accept)
	response, err := c.pages.Do(out)
	if err != nil {
		if errors.Is(err, relay.ErrBlocked) || errors.Is(err, ErrFetchBlocked) {
			return nil, ErrFetchBlocked
		}
		return nil, ErrFetchFailed
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("%w (HTTP %d)", ErrFetchPageStatus, response.StatusCode)
	}
	return response, nil
}

func readablePage(contentType string, body []byte) (title, text string, preview openGraph, err error) {
	if contentType == "" {
		contentType = http.DetectContentType(body)
	}
	mediaType, _, _ := mime.ParseMediaType(contentType)
	switch mediaType {
	case "text/html", "application/xhtml+xml":
		title, text, preview = extractPage(toUTF8(body, contentType))
		return title, text, preview, nil
	case "text/plain", "text/markdown", "application/json":
		return "", string(toUTF8(body, contentType)), openGraph{}, nil
	default:
		return "", "", openGraph{}, ErrFetchUnsupported
	}
}

// Half a character at the end would make toUTF8 take a UTF-8 page for an older encoding.
func withoutCutRune(body []byte) []byte {
	for start := len(body) - 1; start >= 0 && start >= len(body)-utf8.UTFMax; start-- {
		if utf8.RuneStart(body[start]) {
			if !utf8.FullRune(body[start:]) {
				return body[:start]
			}
			break
		}
	}
	return body
}

// Older pages, many Polish ones among them, still come in ISO-8859-2 or windows-1250.
func toUTF8(body []byte, contentType string) []byte {
	if utf8.Valid(body) {
		return body
	}
	encoding, _, _ := charset.DetermineEncoding(body, contentType)
	decoded, err := encoding.NewDecoder().Bytes(body)
	if err != nil {
		return body
	}
	return decoded
}

var hiddenElements = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Noscript: true, atom.Svg: true,
	atom.Template: true, atom.Iframe: true, atom.Nav: true, atom.Footer: true,
}

var blockElements = map[atom.Atom]bool{
	atom.P: true, atom.Div: true, atom.Section: true, atom.Article: true, atom.Main: true,
	atom.Header: true, atom.Aside: true, atom.Ul: true, atom.Ol: true, atom.Dl: true,
	atom.Dt: true, atom.Dd: true, atom.Table: true, atom.Tr: true, atom.Blockquote: true,
	atom.Pre: true, atom.Figure: true, atom.Figcaption: true, atom.Form: true, atom.Hr: true, atom.Br: true,
}

func headingLevel(a atom.Atom) int {
	switch a {
	case atom.H1:
		return 1
	case atom.H2:
		return 2
	case atom.H3:
		return 3
	case atom.H4:
		return 4
	case atom.H5:
		return 5
	case atom.H6:
		return 6
	}
	return 0
}

// Preserve headings, list markers, and preformatted text for the model. Read Open Graph tags for the card.
func extractPage(page []byte) (title, text string, preview openGraph) {
	z := html.NewTokenizer(bytes.NewReader(page))
	var out pageText
	var titleText strings.Builder
	hidden, pre := 0, 0
	inTitle := false
	for {
		token := z.Next()
		if token == html.ErrorToken {
			return strings.Join(strings.Fields(titleText.String()), " "), out.String(), preview
		}
		name, _ := z.TagName()
		a := atom.Lookup(name)
		switch token {
		case html.StartTagToken, html.SelfClosingTagToken:
			if hiddenElements[a] {
				if token == html.StartTagToken {
					hidden++
				}
				continue
			}
			if hidden > 0 {
				continue
			}
			switch {
			case a == atom.Title:
				inTitle = token == html.StartTagToken
			case a == atom.Meta:
				preview.read(z)
			case headingLevel(a) > 0:
				out.newline(2)
				out.raw(strings.Repeat("#", headingLevel(a)) + " ")
			case a == atom.Li:
				out.newline(1)
				out.raw("- ")
			case blockElements[a]:
				out.newline(1)
			}
			if a == atom.Pre && token == html.StartTagToken {
				pre++
			}
		case html.EndTagToken:
			if hiddenElements[a] {
				if hidden > 0 {
					hidden--
				}
				continue
			}
			if hidden > 0 {
				continue
			}
			switch {
			case a == atom.Title:
				inTitle = false
			case headingLevel(a) > 0:
				out.newline(2)
			case a == atom.Td || a == atom.Th:
				out.space()
			case blockElements[a]:
				out.newline(1)
			}
			if a == atom.Pre && pre > 0 {
				pre--
			}
		case html.TextToken:
			switch {
			case hidden > 0:
			case inTitle:
				titleText.Write(z.Text())
			case pre > 0:
				out.raw(strings.ReplaceAll(string(z.Text()), "\r\n", "\n"))
			default:
				out.words(string(z.Text()))
			}
		}
	}
}

// A space between inline pieces is held back until the next word, so a line never ends with one.
type pageText struct {
	b      strings.Builder
	spaced bool
}

func (p *pageText) raw(s string) {
	if p.spaced {
		p.b.WriteByte(' ')
		p.spaced = false
	}
	p.b.WriteString(s)
}

func (p *pageText) space() {
	s := p.b.String()
	p.spaced = s != "" && !strings.HasSuffix(s, "\n") && !strings.HasSuffix(s, " ")
}

// Ends the line; a count of 2 also leaves one blank line. Nested blocks don't stack up more.
func (p *pageText) newline(count int) {
	p.spaced = false
	s := p.b.String()
	if s == "" {
		return
	}
	for have := len(s) - len(strings.TrimRight(s, "\n")); have < count; have++ {
		p.b.WriteByte('\n')
	}
}

func (p *pageText) words(s string) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		if s != "" {
			p.space()
		}
		return
	}
	if first, _ := utf8.DecodeRuneInString(s); unicode.IsSpace(first) {
		p.space()
	}
	p.raw(strings.Join(fields, " "))
	if last, _ := utf8.DecodeLastRuneInString(s); unicode.IsSpace(last) {
		p.space()
	}
}

func (p *pageText) String() string { return strings.TrimSpace(p.b.String()) }

func truncateRunes(s string, limit int) (string, bool) {
	count := 0
	for i := range s {
		if count == limit {
			return s[:i], true
		}
		count++
	}
	return s, false
}
