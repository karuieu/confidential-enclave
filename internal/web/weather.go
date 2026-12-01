package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

const (
	metForecastAddress = "https://api.met.no/weatherapi/locationforecast/2.0/compact"
	nominatimAddress   = "https://nominatim.openstreetmap.org/search"
	// Nominatim allows one request a second (https://operations.osmfoundation.org/policies/nominatim/).
	nominatimInterval = time.Second
	// A lookup holds one of the enclave's places for outgoing calls, so it does not queue for long.
	nominatimWait = 5 * time.Second
	placesFor     = 24 * time.Hour
	// MET asks clients to wait for the Expires header; these bound it when the header is missing or odd.
	forecastAtLeast = 5 * time.Minute
	forecastAtMost  = time.Hour
	// A forecast takes about 10 KB and the enclave's memory is small.
	weatherEntries = 500
	hourlyLines    = 24
)

type place struct {
	name     string
	lat, lon float64
}

type forecast struct {
	updated time.Time
	steps   []forecastStep
}

type forecastStep struct {
	at          time.Time
	temperature float64
	wind        float64
	humidity    float64
	// From next_1_hours where MET gives it, otherwise next_6_hours; hours says which.
	symbol        string
	precipitation float64
	hours         int
}

// Places come from OpenStreetMap's Nominatim, forecasts from MET Norway. Both only ever see the enclave, and the
// coordinates are rounded to about a kilometre, so they learn a town, never a user.
type weatherSources struct {
	nominatim, met string
	lookups        *rate.Limiter
	places         *ttlCache[place]
	forecasts      *ttlCache[forecast]
}

func newWeatherSources(nominatim, met string, interval time.Duration) *weatherSources {
	return &weatherSources{
		nominatim: nominatim, met: met, lookups: rate.NewLimiter(rate.Every(interval), 1),
		places: newTTLCache[place](weatherEntries), forecasts: newTTLCache[forecast](weatherEntries),
	}
}

func isMETForecast(u *url.URL) bool {
	return u.Hostname() == "api.met.no" && u.Path == "/weatherapi/locationforecast/2.0/compact" &&
		strings.TrimSpace(u.Query().Get("place")) != ""
}

func readMETForecast(ctx context.Context, c *Client, u *url.URL) (FetchResponse, error) {
	where, err := c.weather.find(ctx, c, strings.TrimSpace(u.Query().Get("place")))
	if err != nil {
		return FetchResponse{}, err
	}
	f, err := c.weather.forecast(ctx, c, where)
	if err != nil {
		return FetchResponse{}, err
	}
	if len(f.steps) == 0 {
		return FetchResponse{}, ErrFetchFailed
	}

	now := f.steps[0]
	next := nextDay(f.steps)
	local := approximateZone(where.lon)
	days := forecastDays(f.steps, local)
	card := PageCard{
		Title: where.name,
		Weather: &WeatherCard{
			Icon: weatherIcon(now.symbol), Temperature: wholeDegrees(now.temperature), Condition: symbolWords(now.symbol), Days: days,
		},
		Source: "MET Norway · OpenStreetMap",
		AsOf:   f.updated.Format(time.RFC3339),
	}
	var text strings.Builder
	fmt.Fprintf(&text, "Weather forecast from MET Norway (yr.no) for %s (%.2f, %.2f), updated %s. Times are UTC.\n\n",
		where.name, where.lat, where.lon, f.updated.Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(&text, "Now: %s, %s, wind %.0f m/s, humidity %.0f%%.\n%s\n\n",
		celsius(now.temperature), symbolWords(now.symbol), now.wind, now.humidity, next)
	fmt.Fprintf(&text, "Days, counted in the place's approximate local time (%s):\n", local)
	for _, day := range days {
		fmt.Fprintf(&text, "%s: high %d °C, low %d °C, %s around midday\n", day.Date, day.High, day.Low, iconWords[day.Icon])
	}
	text.WriteString("\nHour by hour:\n")
	for i, step := range f.steps {
		if i == hourlyLines {
			text.WriteString("\nThen in steps of six hours:\n")
		}
		if i >= hourlyLines && step.hours != 6 {
			continue
		}
		fmt.Fprintf(&text, "%s: %s, %s, %.1f mm, wind %.0f m/s\n",
			step.at.Format("2006-01-02 15:04"), celsius(step.temperature), symbolWords(step.symbol), step.precipitation, step.wind)
	}
	return FetchResponse{URL: yrAddress(where), Title: card.Title, Text: text.String(), Card: &card}, nil
}

func nextDay(steps []forecastStep) string {
	low, high, wind, rain := math.Inf(1), math.Inf(-1), 0.0, 0.0
	for _, step := range steps[:min(len(steps), hourlyLines)] {
		low, high = min(low, step.temperature), max(high, step.temperature)
		wind = max(wind, step.wind)
		if step.hours == 1 {
			rain += step.precipitation
		}
	}
	return fmt.Sprintf("Next 24 hours: %s to %s, %.1f mm of rain or snow, wind up to %.0f m/s.", celsius(low), celsius(high), rain, wind)
}

// An int, so -0.4 reads as 0 and never as "-0".
func wholeDegrees(t float64) int {
	return int(math.Round(t))
}

func celsius(t float64) string {
	return fmt.Sprintf("%d °C", wholeDegrees(t))
}

const forecastDayCount = 4

// MET gives no time zone, and the card only needs the day each forecast hour falls on, so the zone is the place's
// longitude in whole hours. It can be an hour off (summer time, zones drawn by countries), which moves an hour of
// the night to the next day and barely changes a day's high, low or midday weather.
func approximateZone(lon float64) *time.Location {
	hours := int(math.Round(lon / 15))
	return time.FixedZone(fmt.Sprintf("UTC%+d", hours), hours*3600)
}

// Up to four days from today, each with its high, low and the weather nearest midday.
func forecastDays(steps []forecastStep, local *time.Location) []WeatherDay {
	var days []WeatherDay
	middayDistance := map[string]time.Duration{}
	for _, step := range steps {
		at := step.at.In(local)
		date := at.Format(time.DateOnly)
		if len(days) == 0 || days[len(days)-1].Date != date {
			if len(days) == forecastDayCount {
				break
			}
			days = append(days, WeatherDay{Date: date, High: wholeDegrees(step.temperature), Low: wholeDegrees(step.temperature)})
		}
		day := &days[len(days)-1]
		day.High, day.Low = max(day.High, wholeDegrees(step.temperature)), min(day.Low, wholeDegrees(step.temperature))
		noon := time.Date(at.Year(), at.Month(), at.Day(), 12, 0, 0, 0, local)
		if distance, seen := middayDistance[date]; !seen || at.Sub(noon).Abs() < distance {
			middayDistance[date] = at.Sub(noon).Abs()
			day.Icon = weatherIcon(step.symbol)
		}
	}
	return days
}

var iconWords = map[string]string{
	"clear": "clear", "clear-night": "clear", "partly-cloudy": "partly cloudy", "cloudy": "cloudy", "fog": "fog",
	"rain": "rain", "showers": "showers", "sleet": "sleet", "snow": "snow", "thunder": "thunder",
}

func yrAddress(p place) string {
	return fmt.Sprintf("https://www.yr.no/en/forecast/daily-table/%.2f,%.2f", p.lat, p.lon)
}

func (w *weatherSources) find(ctx context.Context, c *Client, name string) (place, error) {
	key := strings.ToLower(name)
	if hit, ok := w.places.get(key, time.Now()); ok {
		return hit, nil
	}
	if err := w.waitForNominatim(ctx); err != nil {
		return place{}, err
	}
	query := url.Values{"q": {name}, "format": {"jsonv2"}, "limit": {"1"}, "addressdetails": {"1"}, "accept-language": {"en"}}
	var results []struct {
		Name    string `json:"name"`
		Lat     string `json:"lat"`
		Lon     string `json:"lon"`
		Address struct {
			Country string `json:"country"`
		} `json:"address"`
	}
	if err := c.getJSON(ctx, w.nominatim+"?"+query.Encode(), &results); err != nil {
		return place{}, err
	}
	if len(results) == 0 {
		return place{}, ErrFetchNoPlace
	}
	r := results[0]
	var p place
	if _, err := fmt.Sscanf(r.Lat+" "+r.Lon, "%g %g", &p.lat, &p.lon); err != nil {
		return place{}, ErrFetchFailed
	}
	p.lat, p.lon = math.Round(p.lat*100)/100, math.Round(p.lon*100)/100
	p.name = cardText(strings.Join(nonEmpty(r.Name, r.Address.Country), ", "), cardMaxTitleChars)
	w.places.put(key, p, time.Now(), placesFor)
	return p, nil
}

func (w *weatherSources) waitForNominatim(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, nominatimWait)
	defer cancel()
	if err := w.lookups.Wait(ctx); err != nil {
		return ErrFetchFailed
	}
	return nil
}

func (w *weatherSources) forecast(ctx context.Context, c *Client, p place) (forecast, error) {
	key := fmt.Sprintf("%.2f,%.2f", p.lat, p.lon)
	if hit, ok := w.forecasts.get(key, time.Now()); ok {
		return hit, nil
	}
	resp, err := c.get(ctx, fmt.Sprintf("%s?lat=%.2f&lon=%.2f", w.met, p.lat, p.lon), "application/json")
	if err != nil {
		return forecast{}, err
	}
	defer resp.Body.Close()
	f, err := parseMETForecast(io.LimitReader(resp.Body, fetchMaxBodyBytes))
	if err != nil {
		return forecast{}, err
	}
	w.forecasts.put(key, f, time.Now(), forecastLifetime(resp.Header))
	return f, nil
}

func forecastLifetime(h http.Header) time.Duration {
	expires, err := http.ParseTime(h.Get("Expires"))
	if err != nil {
		return forecastAtLeast
	}
	return min(max(time.Until(expires), forecastAtLeast), forecastAtMost)
}

func parseMETForecast(r io.Reader) (forecast, error) {
	type period struct {
		Summary struct {
			Symbol string `json:"symbol_code"`
		} `json:"summary"`
		Details struct {
			Precipitation float64 `json:"precipitation_amount"`
		} `json:"details"`
	}
	var doc struct {
		Properties struct {
			Meta struct {
				UpdatedAt time.Time `json:"updated_at"`
			} `json:"meta"`
			Timeseries []struct {
				Time time.Time `json:"time"`
				Data struct {
					Instant struct {
						Details struct {
							Temperature float64 `json:"air_temperature"`
							Wind        float64 `json:"wind_speed"`
							Humidity    float64 `json:"relative_humidity"`
						} `json:"details"`
					} `json:"instant"`
					Next1h *period `json:"next_1_hours"`
					Next6h *period `json:"next_6_hours"`
				} `json:"data"`
			} `json:"timeseries"`
		} `json:"properties"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return forecast{}, ErrFetchFailed
	}
	f := forecast{updated: doc.Properties.Meta.UpdatedAt.UTC()}
	for _, t := range doc.Properties.Timeseries {
		step := forecastStep{at: t.Time.UTC(), temperature: t.Data.Instant.Details.Temperature,
			wind: t.Data.Instant.Details.Wind, humidity: t.Data.Instant.Details.Humidity}
		switch {
		case t.Data.Next1h != nil:
			step.symbol, step.precipitation, step.hours = t.Data.Next1h.Summary.Symbol, t.Data.Next1h.Details.Precipitation, 1
		case t.Data.Next6h != nil:
			step.symbol, step.precipitation, step.hours = t.Data.Next6h.Summary.Symbol, t.Data.Next6h.Details.Precipitation, 6
		default:
			continue
		}
		f.steps = append(f.steps, step)
	}
	return f, nil
}

// MET's symbol codes in words: "lightrainshowersandthunder_day" is "light rain showers and thunder". Its own codes
// misspell some as "lightssleet" and "lightssnow".
var symbolParts = strings.NewReplacer(
	"clearsky", "clear sky", "partlycloudy", "partly cloudy", "andthunder", " and thunder", "showers", " showers",
	"lights", "light ", "light", "light ", "heavy", "heavy ",
)

func symbolWords(code string) string {
	code, _, _ = strings.Cut(code, "_")
	return strings.Join(strings.Fields(symbolParts.Replace(code)), " ")
}

// The app's weather icon for a MET symbol code; the strongest part of the code decides, thunder over snow over rain.
func weatherIcon(code string) string {
	base, variant, _ := strings.Cut(code, "_")
	switch {
	case strings.Contains(base, "thunder"):
		return "thunder"
	case strings.Contains(base, "snow"):
		return "snow"
	case strings.Contains(base, "sleet"):
		return "sleet"
	case strings.Contains(base, "showers"):
		return "showers"
	case strings.Contains(base, "rain"):
		return "rain"
	case base == "fog":
		return "fog"
	case base == "cloudy":
		return "cloudy"
	case base == "partlycloudy" || base == "fair":
		return "partly-cloudy"
	case variant == "night":
		return "clear-night"
	case base == "clearsky":
		return "clear"
	}
	return ""
}

func nonEmpty(parts ...string) []string {
	kept := parts[:0]
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return kept
}
