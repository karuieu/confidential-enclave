package web

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ecbRatesAddress = "https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml"
	// Link cards to the human-readable version of the rates.
	ecbRatesPage = "https://www.ecb.europa.eu/stats/policy_and_exchange_rates/euro_reference_exchange_rates/html/index.en.html"
	// The ECB publishes on working days around 16:00 CET. Refresh at most hourly.
	ecbRatesFor   = time.Hour
	maxRateAmount = 1e12
)

// The ECB's daily reference rates: how much of each currency one euro buys.
type ecbRates struct {
	day   string
	perEU map[string]float64
	codes []string
}

// One file for every user, so the ECB never learns which currencies anyone asked about.
type ecbRatesCache struct {
	source  string
	mu      sync.Mutex
	rates   ecbRates
	fetched time.Time
	failed  time.Time
	failure error
}

func newECBRatesCache(source string) *ecbRatesCache {
	return &ecbRatesCache{source: source}
}

func isECBRates(u *url.URL) bool {
	return u.Hostname() == "www.ecb.europa.eu" && u.Path == "/stats/eurofxref/eurofxref-daily.xml"
}

func readECBRates(ctx context.Context, c *Client, u *url.URL) (FetchResponse, error) {
	query := u.Query()
	from, to := strings.ToUpper(query.Get("from")), strings.ToUpper(query.Get("to"))
	amount := 1.0
	if raw := query.Get("amount"); raw != "" {
		parsed, err := strconv.ParseFloat(strings.ReplaceAll(raw, ",", ""), 64)
		if err != nil || math.IsNaN(parsed) || parsed <= 0 || parsed > maxRateAmount {
			return FetchResponse{}, ErrFetchNoRate
		}
		amount = parsed
	}
	rates, err := c.ecbRates.get(ctx, c)
	if err != nil {
		return FetchResponse{}, err
	}
	fromRate, okFrom := rates.perEU[from]
	toRate, okTo := rates.perEU[to]
	if !okFrom || !okTo || from == to {
		return FetchResponse{}, ErrFetchNoRate
	}

	rate := toRate / fromRate
	exchange := ExchangeCard{
		Amount: formatAmount(amount) + " " + from,
		Result: formatResult(amount*rate) + " " + to,
		Rates:  []string{oneUnit(from, to, rate), oneUnit(to, from, 1/rate)},
	}
	card := PageCard{Title: currencyName(from) + " to " + currencyName(to), Exchange: &exchange, Source: "ECB reference rate", AsOf: rates.day}
	text := fmt.Sprintf("ECB euro reference rates of %s. They are published on working days around 16:00 CET and are "+
		"not the rate a bank or exchange office pays.\n\n%s = %s (%s; %s).\n\nEvery rate against 1 EUR that day:\n%s",
		rates.day, exchange.Amount, exchange.Result, exchange.Rates[0], exchange.Rates[1], rates.table())
	return FetchResponse{URL: ecbRatesPage, Title: card.Title, Text: text, Card: &card}, nil
}

func (cache *ecbRatesCache) get(ctx context.Context, c *Client) (ecbRates, error) {
	arrived := time.Now()
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.rates.day != "" && time.Since(cache.fetched) < ecbRatesFor {
		return cache.rates, nil
	}
	// Callers that waited here while a read failed share its outcome. If each tried again in turn, a silent ECB
	// server would hold all of the enclave's places for outgoing calls for minutes.
	err := cache.failure
	if !cache.failed.After(arrived) {
		var rates ecbRates
		if rates, err = fetchECBRates(ctx, c, cache.source); err == nil {
			cache.rates, cache.fetched = rates, time.Now()
			return rates, nil
		}
		// A caller that gave up says nothing about the ECB.
		if ctx.Err() == nil {
			cache.failed, cache.failure = time.Now(), err
		}
	}
	if cache.rates.day != "" {
		// During an outage, both the card and the text still show the rates' original date.
		return cache.rates, nil
	}
	return ecbRates{}, err
}

func fetchECBRates(ctx context.Context, c *Client, source string) (ecbRates, error) {
	resp, err := c.get(ctx, source, "application/xml,text/xml")
	if err != nil {
		return ecbRates{}, err
	}
	defer resp.Body.Close()
	return parseECBRates(io.LimitReader(resp.Body, fetchMaxBodyBytes))
}

func parseECBRates(r io.Reader) (ecbRates, error) {
	var doc struct {
		Cube struct {
			Day struct {
				Time  string `xml:"time,attr"`
				Rates []struct {
					Currency string  `xml:"currency,attr"`
					Rate     float64 `xml:"rate,attr"`
				} `xml:"Cube"`
			} `xml:"Cube"`
		} `xml:"Cube"`
	}
	if err := xml.NewDecoder(r).Decode(&doc); err != nil {
		return ecbRates{}, ErrFetchFailed
	}
	day := doc.Cube.Day
	if _, err := time.Parse(time.DateOnly, day.Time); err != nil || len(day.Rates) == 0 {
		return ecbRates{}, ErrFetchFailed
	}
	rates := ecbRates{day: day.Time, perEU: map[string]float64{"EUR": 1}}
	for _, r := range day.Rates {
		if r.Rate > 0 && len(r.Currency) == 3 {
			rates.perEU[r.Currency] = r.Rate
			rates.codes = append(rates.codes, r.Currency)
		}
	}
	return rates, nil
}

func (r ecbRates) table() string {
	lines := make([]string, len(r.codes))
	for i, code := range slices.Sorted(slices.Values(r.codes)) {
		lines[i] = fmt.Sprintf("%s %s", code, strconv.FormatFloat(r.perEU[code], 'f', -1, 64))
	}
	return strings.Join(lines, "\n")
}

func oneUnit(from, to string, rate float64) string {
	return fmt.Sprintf("1 %s = %s %s", from, formatRate(rate), to)
}

// A currency the ECB starts publishing later goes by its code until it is added here.
func currencyName(code string) string {
	if name, ok := currencyNames[code]; ok {
		return name
	}
	return code
}

var currencyNames = map[string]string{
	"EUR": "Euro", "USD": "US dollar", "JPY": "Japanese yen", "CZK": "Czech koruna", "DKK": "Danish krone",
	"GBP": "Pound sterling", "HUF": "Hungarian forint", "PLN": "Polish złoty", "RON": "Romanian leu",
	"SEK": "Swedish krona", "CHF": "Swiss franc", "ISK": "Icelandic króna", "NOK": "Norwegian krone",
	"TRY": "Turkish lira", "AUD": "Australian dollar", "BRL": "Brazilian real", "CAD": "Canadian dollar",
	"CNY": "Chinese yuan", "HKD": "Hong Kong dollar", "IDR": "Indonesian rupiah", "ILS": "Israeli shekel",
	"INR": "Indian rupee", "KRW": "South Korean won", "MXN": "Mexican peso", "MYR": "Malaysian ringgit",
	"NZD": "New Zealand dollar", "PHP": "Philippine peso", "SGD": "Singapore dollar", "THB": "Thai baht",
	"ZAR": "South African rand",
}

// 4 decimals for a rate of 1 or more, otherwise 4 significant digits, so 0.005689 doesn't round to 0.0057.
func formatRate(v float64) string {
	decimals := 4
	if v < 1 {
		decimals = max(4-int(math.Floor(math.Log10(v)))-1, 4)
	}
	return strconv.FormatFloat(v, 'f', decimals, 64)
}

// Below 1, two decimals would round 1 JPY in euros to 0.01, so a small result keeps the rate's precision.
func formatResult(v float64) string {
	if v < 1 {
		return formatRate(v)
	}
	return formatAmount(v)
}

// Thousands grouped and two decimals unless they are zero, the way the card and the model's text both show money:
// 12,345.60 and 250.
func formatAmount(v float64) string {
	whole, cents, _ := strings.Cut(strconv.FormatFloat(v, 'f', 2, 64), ".")
	var grouped strings.Builder
	for i, digit := range whole {
		if i > 0 && (len(whole)-i)%3 == 0 {
			grouped.WriteByte(',')
		}
		grouped.WriteRune(digit)
	}
	if cents == "00" {
		return grouped.String()
	}
	return grouped.String() + "." + cents
}
