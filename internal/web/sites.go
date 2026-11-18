package web

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

// A site whose own API gives a better answer than its page. Karui's page-cards skill tells the model about them, and
// webclient-tests/lib/skills/pageCardsSkill.test.ts holds it to these addresses.
type siteHandler struct {
	matches func(u *url.URL) bool
	// Answers in place of the plain page fetch; every error is a fetch sentinel, as for a page.
	read func(ctx context.Context, c *Client, u *url.URL) (FetchResponse, error)
}

var siteHandlers = []siteHandler{
	{matches: isWikipediaArticle, read: readWikipedia},
	{matches: isECBRates, read: readECBRates},
	{matches: isMETForecast, read: readMETForecast},
}

func siteFor(u *url.URL) *siteHandler {
	for i := range siteHandlers {
		if siteHandlers[i].matches(u) {
			return &siteHandlers[i]
		}
	}
	return nil
}

func (c *Client) getJSON(ctx context.Context, address string, into any) error {
	resp, err := c.get(ctx, address, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, fetchMaxBodyBytes)).Decode(into); err != nil {
		return ErrFetchFailed
	}
	return nil
}

func isWikipediaArticle(u *url.URL) bool {
	return strings.HasSuffix(u.Hostname(), ".wikipedia.org") && wikipediaTitle(u) != ""
}

func wikipediaTitle(u *url.URL) string {
	title, found := strings.CutPrefix(u.EscapedPath(), "/wiki/")
	if !found || strings.Contains(title, "/") {
		return ""
	}
	return title
}

// The article as a page, with its card from the wiki's REST summary (https://en.wikipedia.org/api/rest_v1/), which
// is cleaner than the article's preview tags. Either half answers when the other fails.
func readWikipedia(ctx context.Context, c *Client, u *url.URL) (FetchResponse, error) {
	page, pageErr := c.fetchPage(ctx, u)
	card, err := wikipediaCard(ctx, c, u)
	switch {
	case err != nil:
		return page, pageErr
	case pageErr != nil:
		return FetchResponse{URL: u.String(), Title: card.Title, Text: card.Description, Card: &card}, nil
	}
	page.Card = &card
	return page, nil
}

// The title stays escaped as it was in the page address.
func wikipediaCard(ctx context.Context, c *Client, u *url.URL) (PageCard, error) {
	var summary struct {
		Title     string `json:"title"`
		Extract   string `json:"extract"`
		Thumbnail struct {
			Source string `json:"source"`
		} `json:"thumbnail"`
	}
	if err := c.getJSON(ctx, u.Scheme+"://"+u.Host+"/api/rest_v1/page/summary/"+wikipediaTitle(u), &summary); err != nil {
		return PageCard{}, err
	}
	if summary.Title == "" {
		return PageCard{}, ErrFetchFailed
	}
	return PageCard{
		Title:       cardText(summary.Title, cardMaxTitleChars),
		Description: cardText(summary.Extract, cardMaxDescriptionChars),
		Image:       cardImage(summary.Thumbnail.Source, u),
	}, nil
}
