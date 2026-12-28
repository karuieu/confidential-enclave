package web

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const metSample = `{"properties":{"meta":{"updated_at":"2026-11-16T23:20:38Z"},"timeseries":[
	{"time":"2026-11-16T23:00:00Z","data":{"instant":{"details":{"air_temperature":4.0,"wind_speed":5.5,"relative_humidity":95.1}},
		"next_1_hours":{"summary":{"symbol_code":"partlycloudy_night"},"details":{"precipitation_amount":0.0}}}},
	{"time":"2026-11-17T00:00:00Z","data":{"instant":{"details":{"air_temperature":-0.4,"wind_speed":7.2,"relative_humidity":90}},
		"next_1_hours":{"summary":{"symbol_code":"lightrain"},"details":{"precipitation_amount":1.3}}}},
	{"time":"2026-11-19T12:00:00Z","data":{"instant":{"details":{"air_temperature":11.4,"wind_speed":5.8,"relative_humidity":61}},
		"next_6_hours":{"summary":{"symbol_code":"heavyrainshowersandthunder_day"},"details":{"precipitation_amount":6.2}}}},
	{"time":"2026-11-26T12:00:00Z","data":{"instant":{"details":{"air_temperature":3}}}}
]}}`

type weatherCalls struct{ lookups, forecasts atomic.Int32 }

func weatherClient(t *testing.T, calls *weatherCalls, interval time.Duration) *Client {
	t.Helper()
	server := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			calls.lookups.Add(1)
			if r.URL.Query().Get("q") == "Nowhere" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_, _ = w.Write([]byte(`[{"name":"Kraków","lat":"50.0619474","lon":"19.9368564","address":{"country":"Poland"}}]`))
		case "/compact":
			calls.forecasts.Add(1)
			// The place's name goes only to the lookup; MET gets rounded coordinates and nothing else.
			if r.URL.RawQuery != "lat=50.06&lon=19.94" {
				t.Errorf("MET got %s", r.URL.RawQuery)
			}
			w.Header().Set("Expires", time.Now().Add(30*time.Minute).UTC().Format(http.TimeFormat))
			_, _ = w.Write([]byte(metSample))
		default:
			http.NotFound(w, r)
		}
	})
	client := New(allowAnyAddr)
	client.weather = newWeatherSources(server.URL+"/search", server.URL+"/compact", interval)
	return client
}

func TestFetchGivesTheWeatherForAPlace(t *testing.T) {
	var calls weatherCalls
	client := weatherClient(t, &calls, time.Millisecond)

	got, err := client.Fetch(context.Background(), FetchRequest{URL: metForecastAddress + "?place=Krak%C3%B3w,Poland"})
	if err != nil {
		t.Fatal(err)
	}
	// -0.4 °C must read as 0 °C, not -0 °C.
	next := "Next 24 hours: 0 °C to 11 °C, 1.3 mm of rain or snow, wind up to 7 m/s."
	// Kraków's longitude puts it at UTC+1, so 23:00 UTC on the 16th is already the 17th there.
	want := PageCard{
		Title: "Kraków, Poland",
		Weather: &WeatherCard{Icon: "partly-cloudy", Temperature: 4, Condition: "partly cloudy", Days: []WeatherDay{
			{Date: "2026-11-17", Icon: "rain", High: 4, Low: 0},
			{Date: "2026-11-19", Icon: "thunder", High: 11, Low: 11},
		}},
		Source: "MET Norway · OpenStreetMap",
		AsOf:   "2026-11-16T23:20:38Z",
	}
	if got.Card == nil || !reflect.DeepEqual(*got.Card, want) || got.URL != "https://www.yr.no/en/forecast/daily-table/50.06,19.94" {
		t.Fatalf("response = %+v", got)
	}
	for _, part := range []string{next, "Now: 4 °C, partly cloudy", "updated 2026-11-16 23:20 UTC", "(UTC+1)",
		"2026-11-17: high 4 °C, low 0 °C, rain around midday", "2026-11-19: high 11 °C, low 11 °C, thunder around midday",
		"2026-11-17 00:00: 0 °C, light rain, 1.3 mm", "2026-11-19 12:00: 11 °C, heavy rain showers and thunder, 6.2 mm"} {
		if !strings.Contains(got.Text, part) {
			t.Errorf("the model's text lacks %q:\n%s", part, got.Text)
		}
	}
	if _, err := client.Fetch(context.Background(), FetchRequest{URL: metForecastAddress + "?place=KRAKÓW,POLAND"}); err != nil ||
		calls.lookups.Load() != 1 || calls.forecasts.Load() != 1 {
		t.Errorf("the same place again must come from the caches: %d lookups, %d forecasts, %v", calls.lookups.Load(), calls.forecasts.Load(), err)
	}
	if _, err := client.Fetch(context.Background(), FetchRequest{URL: metForecastAddress + "?place=Nowhere"}); !errors.Is(err, ErrFetchNoPlace) {
		t.Errorf("an unknown place: %v, want ErrFetchNoPlace", err)
	}
}

func TestNominatimGetsOneRequestPerInterval(t *testing.T) {
	var calls weatherCalls
	interval := 80 * time.Millisecond
	client := weatherClient(t, &calls, interval)
	start := time.Now()
	for _, name := range []string{"Kraków", "Krakow", "Cracow"} {
		if _, err := client.weather.find(context.Background(), client, name); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 2*interval {
		t.Errorf("three lookups took %v; Nominatim allows one per interval of %v", elapsed, interval)
	}
}

func TestLookupGivesUpInsteadOfHoldingItsPlaceInTheQueue(t *testing.T) {
	var calls weatherCalls
	client := weatherClient(t, &calls, time.Hour)
	if _, err := client.weather.find(context.Background(), client, "Kraków"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := client.weather.find(context.Background(), client, "Krakow"); !errors.Is(err, ErrFetchFailed) {
		t.Errorf("error = %v, want ErrFetchFailed", err)
	}
	if waited := time.Since(start); waited > nominatimWait {
		t.Errorf("waited %v", waited)
	}
	if calls.lookups.Load() != 1 {
		t.Errorf("%d lookups reached Nominatim", calls.lookups.Load())
	}
}

func TestForecastDaysStopAtFour(t *testing.T) {
	var steps []forecastStep
	start := time.Date(2026, 11, 16, 23, 0, 0, 0, time.UTC)
	for h := range 7 * 24 {
		steps = append(steps, forecastStep{at: start.Add(time.Duration(h) * time.Hour), temperature: float64(h % 24), symbol: "cloudy"})
	}
	days := forecastDays(steps, approximateZone(19.94))
	if len(days) != forecastDayCount || days[0].Date != "2026-11-17" || days[3].Date != "2026-11-20" || days[1].High != 23 || days[1].Low != 0 {
		t.Errorf("days = %+v", days)
	}
	if zone := approximateZone(-74.0); zone.String() != "UTC-5" {
		t.Errorf("New York's longitude gave %s", zone)
	}
}

func TestWeatherIcon(t *testing.T) {
	cases := map[string]string{
		"clearsky_day": "clear", "clearsky_night": "clear-night", "fair_night": "partly-cloudy", "partlycloudy_day": "partly-cloudy",
		"cloudy": "cloudy", "fog": "fog", "lightrain": "rain", "rainshowers_day": "showers", "heavysleet": "sleet",
		"lightsnowshowers_night": "snow", "lightssnowshowersandthunder_day": "thunder",
	}
	for code, want := range cases {
		if got := weatherIcon(code); got != want {
			t.Errorf("weatherIcon(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestSymbolWords(t *testing.T) {
	cases := map[string]string{
		"clearsky_day":                       "clear sky",
		"partlycloudy_polartwilight":         "partly cloudy",
		"lightrainshowersandthunder_day":     "light rain showers and thunder",
		"lightssleetshowersandthunder_night": "light sleet showers and thunder",
		"lightssnowshowersandthunder_day":    "light snow showers and thunder",
		"lightsnow":                          "light snow",
		"lightsleet":                         "light sleet",
		"lightsnowshowers_day":               "light snow showers",
		"lightsleetshowers_night":            "light sleet showers",
		"heavysnow":                          "heavy snow",
		"fog":                                "fog",
	}
	for code, want := range cases {
		if got := symbolWords(code); got != want {
			t.Errorf("symbolWords(%q) = %q, want %q", code, got, want)
		}
	}
}
