package web

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"strings"
)

const wikipediaMaxPhotos = 4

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

// The article as a page, with its card from the wiki's REST API (https://en.wikipedia.org/api/rest_v1/), which is
// cleaner than the article's preview tags. Either half answers when the other fails.
func readWikipedia(ctx context.Context, c *Client, u *url.URL) (FetchResponse, error) {
	photos := make(chan []CardPhoto, 1)
	go func() { photos <- wikipediaPhotos(ctx, c, u) }()
	page, pageErr := c.fetchPage(ctx, u)
	card, extract, err := wikipediaCard(ctx, c, u)
	listed := <-photos
	switch {
	case err != nil:
		return page, pageErr
	case len(listed) > 0:
		card.Photos = listed
	case card.Image != "":
		card.Photos = []CardPhoto{{Caption: card.Title, Image: card.Image}}
	}
	card.Image = ""
	if pageErr != nil {
		return FetchResponse{URL: u.String(), Title: card.Title, Text: extract, Card: &card}, nil
	}
	page.Card = &card
	return page, nil
}

// The card has the one-line description (from Wikidata) and not the summary, which the answer gives anyway; the
// summary comes back for the model when the page itself can't be read. The title stays escaped as in the address.
func wikipediaCard(ctx context.Context, c *Client, u *url.URL) (PageCard, string, error) {
	var summary struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Extract     string `json:"extract"`
		Thumbnail   struct {
			Source string `json:"source"`
		} `json:"thumbnail"`
	}
	if err := c.getJSON(ctx, u.Scheme+"://"+u.Host+"/api/rest_v1/page/summary/"+wikipediaTitle(u), &summary); err != nil {
		return PageCard{}, "", err
	}
	if summary.Title == "" {
		return PageCard{}, "", ErrFetchFailed
	}
	return PageCard{
		Title:       cardText(summary.Title, cardMaxTitleChars),
		Description: cardText(summary.Description, cardMaxDescriptionChars),
		Image:       cardImage(summary.Thumbnail.Source, u),
	}, cardText(summary.Extract, cardMaxDescriptionChars), nil
}

// The article's first pictures, in page order. Drawings in SVG are skipped: Image never serves SVG.
func wikipediaPhotos(ctx context.Context, c *Client, u *url.URL) []CardPhoto {
	var list struct {
		Items []struct {
			Type          string `json:"type"`
			Title         string `json:"title"`
			ShowInGallery bool   `json:"showInGallery"`
			Caption       struct {
				Text string `json:"text"`
			} `json:"caption"`
			Srcset []struct {
				Src string `json:"src"`
			} `json:"srcset"`
		} `json:"items"`
	}
	if c.getJSON(ctx, u.Scheme+"://"+u.Host+"/api/rest_v1/page/media-list/"+wikipediaTitle(u), &list) != nil {
		return nil
	}
	var photos []CardPhoto
	for _, item := range list.Items {
		if len(photos) == wikipediaMaxPhotos {
			break
		}
		if item.Type != "image" || !item.ShowInGallery || len(item.Srcset) == 0 || strings.EqualFold(path.Ext(item.Title), ".svg") {
			continue
		}
		image := cardImage(item.Srcset[0].Src, u)
		if image == "" {
			continue
		}
		caption := cardText(item.Caption.Text, cardMaxTitleChars)
		if caption == "" {
			caption = cardText(fileName(item.Title), cardMaxTitleChars)
		}
		photos = append(photos, CardPhoto{Caption: caption, Image: image})
	}
	return photos
}

// "File:Mitochondrial_Ferritin.png" or "Plik:…" reads as "Mitochondrial Ferritin".
func fileName(title string) string {
	if _, name, found := strings.Cut(title, ":"); found {
		title = name
	}
	return strings.ReplaceAll(strings.TrimSuffix(title, path.Ext(title)), "_", " ")
}
