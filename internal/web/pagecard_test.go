package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"karui/enclave/internal/relay"
)

// The smallest valid PNG: http.DetectContentType must call it image/png.
var tinyPNG = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82")

func TestFetchReadsTheOpenGraphCard(t *testing.T) {
	server := page(t, "text/html", `<html><head><title>Lisbon guide</title>
		<meta property="og:title" content="A weekend in Lisbon">
		<meta property="og:description" content="  Where to eat,
		walk and swim.  ">
		<meta property="og:image" content="/img/tram.jpg">
		</head><body><p>Take tram 28.</p></body></html>`)
	s := New(allowAnyAddr)

	got, err := s.Fetch(context.Background(), FetchRequest{URL: server.URL + "/guides/lisbon"})
	if err != nil {
		t.Fatal(err)
	}
	want := PageCard{Title: "A weekend in Lisbon", Description: "Where to eat, walk and swim.", Image: server.URL + "/img/tram.jpg"}
	if got.Card == nil || !reflect.DeepEqual(*got.Card, want) {
		t.Fatalf("card = %+v, want %+v", got.Card, want)
	}
	if got.Text != "Take tram 28." || got.Title != "Lisbon guide" {
		t.Errorf("the tags must not change the page text: %q %q", got.Title, got.Text)
	}
}

func TestCardTextEndsAtAWholeWord(t *testing.T) {
	long := strings.Repeat("iron ", 100)
	got := cardText(long, cardMaxDescriptionChars)
	if utf8.RuneCountInString(got) > cardMaxDescriptionChars || !strings.HasSuffix(got, "iron…") {
		t.Errorf("cardText = %q (%d runes)", got, utf8.RuneCountInString(got))
	}
	if got := cardText(" Short  text. ", cardMaxDescriptionChars); got != "Short text." {
		t.Errorf("short text changed: %q", got)
	}
}

func TestFetchGivesNoCardWithoutADescriptionOrImage(t *testing.T) {
	pages := map[string]string{
		"no tags":    "<title>Notes</title><p>Hello.</p>",
		"title only": `<meta property="og:title" content="Notes"><p>Hello.</p>`,
		"bad image":  `<meta property="og:image" content="javascript:alert(1)"><p>Hello.</p>`,
	}
	s := New(allowAnyAddr)
	for name, body := range pages {
		got, err := s.Fetch(context.Background(), FetchRequest{URL: page(t, "text/html", body).URL})
		if err != nil || got.Card != nil {
			t.Errorf("%s: card = %+v, err = %v", name, got.Card, err)
		}
	}
}

func TestImageAllowsOnlyRasterImages(t *testing.T) {
	client := New(allowAnyAddr)
	got, err := client.Image(context.Background(), FetchRequest{URL: page(t, "text/plain", string(tinyPNG)).URL})
	if err != nil || got.ContentType != "image/png" || !bytes.Equal(got.Data, tinyPNG) {
		t.Fatalf("a PNG served with the wrong header: %q %v", got.ContentType, err)
	}
	encoded, _ := json.Marshal(ImageResponse{ContentType: "image/png", Data: []byte{1, 2}})
	if string(encoded) != `{"content_type":"image/png","data":"AQI="}` {
		t.Errorf("encoded = %s", encoded)
	}
	for name, body := range map[string]string{
		"SVG":      `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`,
		"HTML":     "<html><body>not an image</body></html>",
		"too big":  string(tinyPNG) + strings.Repeat("\x00", imageMaxBytes),
		"no bytes": "",
	} {
		if _, err := client.Image(context.Background(), FetchRequest{URL: page(t, "image/png", body).URL}); !errors.Is(err, ErrFetchNotImage) {
			t.Errorf("%s: error = %v, want ErrFetchNotImage", name, err)
		}
	}
	blocked := New(relay.IsPublicWeb)
	if _, err := blocked.Image(context.Background(), FetchRequest{URL: page(t, "image/png", string(tinyPNG)).URL}); !errors.Is(err, ErrFetchBlocked) {
		t.Errorf("an image on a blocked address: %v, want ErrFetchBlocked", err)
	}
}

func TestSiteKeys(t *testing.T) {
	cases := []struct {
		address, wiki string
	}{
		{"https://en.wikipedia.org/wiki/Ferritin", "Ferritin"},
		{"https://pl.wikipedia.org/wiki/Zamek_Kr%C3%B3lewski", "Zamek_Kr%C3%B3lewski"},
		{"https://en.m.wikipedia.org/wiki/Ferritin", "Ferritin"},
		{"https://en.wikipedia.org/w/index.php?title=Ferritin", ""},
		{"https://wikipedia.org.example.com/wiki/Ferritin", ""},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.address)
		if got := isWikipediaArticle(u); got != (c.wiki != "") {
			t.Errorf("isWikipediaArticle(%s) = %v", c.address, got)
		}
		if got := wikipediaTitle(u); c.wiki != "" && got != c.wiki {
			t.Errorf("wikipediaTitle(%s) = %q, want %q", c.address, got, c.wiki)
		}
	}
}

func TestReadWikipediaAddsTheArticleCard(t *testing.T) {
	summaryUp, mediaUp := true, true
	wiki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/api/rest_v1/page/summary/Zamek_Kr%C3%B3lewski":
			if !summaryUp {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"title":"Zamek Królewski","description":"royal castle in Warsaw","extract":"A royal castle in Warsaw.",
				"thumbnail":{"source":"https://upload.wikimedia.org/castle.jpg"}}`))
		case "/api/rest_v1/page/media-list/Zamek_Kr%C3%B3lewski":
			if !mediaUp {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"items":[
				{"type":"image","title":"File:Castle_square.jpg","showInGallery":true,"caption":{"text":"The castle from the square"},"srcset":[{"src":"//upload.wikimedia.org/square.jpg"}]},
				{"type":"image","title":"File:Coat_of_arms.svg","showInGallery":true,"srcset":[{"src":"//upload.wikimedia.org/arms.svg"}]},
				{"type":"video","title":"File:Tour.webm","showInGallery":true,"srcset":[{"src":"//upload.wikimedia.org/tour.webm"}]},
				{"type":"image","title":"File:Icon.png","showInGallery":false,"srcset":[{"src":"//upload.wikimedia.org/icon.png"}]},
				{"type":"image","title":"Plik:Throne_room_1939.jpg","showInGallery":true,"srcset":[{"src":"//upload.wikimedia.org/throne.jpg"}]},
				{"type":"image","title":"File:A.jpg","showInGallery":true,"srcset":[{"src":"//upload.wikimedia.org/a.jpg"}]},
				{"type":"image","title":"File:B.jpg","showInGallery":true,"srcset":[{"src":"//upload.wikimedia.org/b.jpg"}]},
				{"type":"image","title":"File:C.jpg","showInGallery":true,"srcset":[{"src":"//upload.wikimedia.org/c.jpg"}]}]}`))
		case "/wiki/Zamek_Kr%C3%B3lewski":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<title>Zamek Królewski – Wikipedia</title><p>The castle was rebuilt in 1984.</p>`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(wiki.Close)
	s := New(allowAnyAddr)
	article, _ := url.Parse(wiki.URL + "/wiki/Zamek_Kr%C3%B3lewski")
	photo := func(caption, file string) CardPhoto {
		return CardPhoto{Caption: caption, Image: "http://upload.wikimedia.org/" + file}
	}
	want := PageCard{Title: "Zamek Królewski", Description: "royal castle in Warsaw", Photos: []CardPhoto{
		photo("The castle from the square", "square.jpg"), photo("Throne room 1939", "throne.jpg"), photo("A", "a.jpg"), photo("B", "b.jpg"),
	}}

	got, err := readWikipedia(context.Background(), s, article)
	if err != nil || got.Card == nil || !reflect.DeepEqual(*got.Card, want) || got.Text != "The castle was rebuilt in 1984." {
		t.Fatalf("article: %+v %v", got.Card, err)
	}

	mediaUp = false
	got, err = readWikipedia(context.Background(), s, article)
	thumbnail := []CardPhoto{{Caption: "Zamek Królewski", Image: "https://upload.wikimedia.org/castle.jpg"}}
	if err != nil || got.Card == nil || !reflect.DeepEqual(got.Card.Photos, thumbnail) || got.Card.Image != "" {
		t.Errorf("without the picture list the summary's thumbnail stands in: %+v %v", got.Card, err)
	}

	missing, _ := url.Parse(wiki.URL + "/wiki/Gone")
	if _, err := readWikipedia(context.Background(), s, missing); err == nil {
		t.Error("an article with neither a page nor a summary must fail")
	}

	summaryUp = false
	got, err = readWikipedia(context.Background(), s, article)
	if err != nil || got.Card != nil || got.Text != "The castle was rebuilt in 1984." {
		t.Errorf("without the summary the page still answers, without a card: %+v %v", got, err)
	}
}
