package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

const (
	cardMaxTitleChars       = 200
	cardMaxDescriptionChars = 300
	imageMaxBytes           = 1 << 20
)

// PageCard is what the app shows under the answer. The model reads the same values in the page text, so the two
// cannot disagree.
type PageCard struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	// The browser loads it through Image: the app's CSP allows no image host, and a direct load would show the user's
	// address and the page to the image host.
	Image string `json:"image,omitempty"`
	// An encyclopedia article's pictures, loaded through Image like the one above.
	Photos   []CardPhoto   `json:"photos,omitempty"`
	Weather  *WeatherCard  `json:"weather,omitempty"`
	Exchange *ExchangeCard `json:"exchange,omitempty"`
	// Who the data comes from, when the page's own domain doesn't say it.
	Source string `json:"source,omitempty"`
	// When the data holds: a day (2026-11-16) or a moment (2026-11-16T23:20:38Z).
	AsOf string `json:"as_of,omitempty"`
}

type CardPhoto struct {
	Caption string `json:"caption"`
	Image   string `json:"image"`
}

// WeatherCard has temperatures in whole degrees Celsius. Icon is one of the app's weather icons: clear, clear-night,
// partly-cloudy, cloudy, fog, rain, showers, sleet, snow, thunder.
type WeatherCard struct {
	Icon        string       `json:"icon"`
	Temperature int          `json:"temperature"`
	Condition   string       `json:"condition"`
	Days        []WeatherDay `json:"days"`
}

type WeatherDay struct {
	Date string `json:"date"`
	Icon string `json:"icon"`
	High int    `json:"high"`
	Low  int    `json:"low"`
}

// ExchangeCard holds the strings the model reads too, such as "250 USD", "999.41 PLN" and "1 USD = 3.9976 PLN".
type ExchangeCard struct {
	Amount string   `json:"amount"`
	Result string   `json:"result"`
	Rates  []string `json:"rates"`
}

// ImageResponse is a card's image; Data travels as base64 in the sealed reply.
type ImageResponse struct {
	ContentType string `json:"content_type"`
	Data        []byte `json:"data"`
}

// The preview tags a page sets for link previews (https://ogp.me).
type openGraph struct {
	title, description, image string
}

func (g *openGraph) read(z *html.Tokenizer) {
	var key, content string
	for {
		name, value, more := z.TagAttr()
		switch string(name) {
		case "property", "name":
			key = string(value)
		case "content":
			content = string(value)
		}
		if !more {
			break
		}
	}
	switch key {
	case "og:title":
		g.title = content
	case "og:description":
		g.description = content
	case "og:image":
		g.image = content
	}
}

// A page with neither a description nor an image gets no card: its title alone is already in the step list.
func (g openGraph) card(pageTitle string, page *url.URL) *PageCard {
	image := cardImage(g.image, page)
	description := cardText(g.description, cardMaxDescriptionChars)
	if description == "" && image == "" {
		return nil
	}
	title := cardText(g.title, cardMaxTitleChars)
	if title == "" {
		title = cardText(pageTitle, cardMaxTitleChars)
	}
	return &PageCard{Title: title, Description: description, Image: image}
}

// Collapses whitespace and, past the limit, ends at the last whole word.
func cardText(s string, limit int) string {
	s, cut := truncateRunes(strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " "), limit-1)
	if !cut {
		return s
	}
	if space := strings.LastIndexByte(s, ' '); space > 0 {
		s = s[:space]
	}
	return strings.TrimRight(s, " ,;:") + "…"
}

// The image address as the browser will send it back to Image, resolved against the page.
func cardImage(raw string, page *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := page.Parse(raw)
	if err != nil || checkFetchURL(u) != nil || len(u.String()) > fetchMaxURLChars {
		return ""
	}
	return u.String()
}

var cardImageTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/webp": true}

// Image fetches a card's image with the same address checks as a page. The type is read from the bytes, not the
// header, and SVG is never allowed, since it can carry script.
func (c *Client) Image(ctx context.Context, request FetchRequest) (ImageResponse, error) {
	address, err := parseFetchURL(request.URL)
	if err != nil {
		return ImageResponse{}, err
	}
	response, err := c.get(ctx, address.String(), "image/webp,image/png,image/jpeg")
	if err != nil {
		return ImageResponse{}, err
	}
	defer response.Body.Close()
	image, err := io.ReadAll(io.LimitReader(response.Body, imageMaxBytes+1))
	if err != nil {
		return ImageResponse{}, ErrFetchFailed
	}
	contentType := http.DetectContentType(image)
	if len(image) > imageMaxBytes || !cardImageTypes[contentType] {
		return ImageResponse{}, ErrFetchNotImage
	}
	return ImageResponse{ContentType: contentType, Data: image}, nil
}
