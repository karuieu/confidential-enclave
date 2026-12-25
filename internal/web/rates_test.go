package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const ecbSample = `<?xml version="1.0" encoding="UTF-8"?>
<gesmes:Envelope xmlns:gesmes="http://www.gesmes.org/xml/2002-08-01" xmlns="http://www.ecb.int/vocabulary/2002-08-01/eurofxref">
	<gesmes:subject>Reference rates</gesmes:subject>
	<Cube>
		<Cube time='2026-11-16'>
			<Cube currency='USD' rate='1.1014'/>
			<Cube currency='JPY' rate='175.78'/>
			<Cube currency='PLN' rate='4.4030'/>
		</Cube>
	</Cube>
</gesmes:Envelope>`

func ecbServer(t *testing.T, calls *atomic.Int32, up *atomic.Bool) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !up.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(ecbSample))
	}))
	t.Cleanup(server.Close)
	client := New(allowAnyAddr)
	client.ecbRates = newECBRatesCache(server.URL)
	return client
}

func TestFetchConvertsWithTheECBRates(t *testing.T) {
	var calls atomic.Int32
	var up atomic.Bool
	up.Store(true)
	s := ecbServer(t, &calls, &up)

	got, err := s.Fetch(context.Background(), FetchRequest{URL: ecbRatesAddress + "?from=usd&to=PLN&amount=250"})
	if err != nil {
		t.Fatal(err)
	}
	// 4.4030 / 1.1014 = 3.99764..., and 250 of it is 999.41.
	want := PageCard{
		Title:    "US dollar to Polish złoty",
		Exchange: &ExchangeCard{Amount: "250 USD", Result: "999.41 PLN", Rates: []string{"1 USD = 3.9976 PLN", "1 PLN = 0.2501 USD"}},
		Source:   "ECB reference rate",
		AsOf:     "2026-11-16",
	}
	if got.Card == nil || !reflect.DeepEqual(*got.Card, want) || got.URL != ecbRatesPage {
		t.Fatalf("card = %+v exchange = %+v", got.Card, got.Card.Exchange)
	}
	for _, part := range []string{"250 USD = 999.41 PLN", "1 USD = 3.9976 PLN", "1 PLN = 0.2501 USD", "2026-11-16", "JPY 175.78", "not the rate a bank"} {
		if !strings.Contains(got.Text, part) {
			t.Errorf("the model's text lacks %q:\n%s", part, got.Text)
		}
	}

	one, err := s.Fetch(context.Background(), FetchRequest{URL: ecbRatesAddress + "?from=JPY&to=EUR"})
	if err != nil || one.Card.Exchange.Result != "0.005689 EUR" || one.Card.Exchange.Rates[1] != "1 EUR = 175.7800 JPY" || one.Card.Title != "Japanese yen to Euro" {
		t.Errorf("a rate below one keeps four significant digits: %+v %v", one.Card, err)
	}
	if calls.Load() != 1 {
		t.Errorf("the daily file was read %d times; one file serves every pair for an hour", calls.Load())
	}

	for _, query := range []string{"?from=USD&to=RUB", "?from=PLN&to=PLN", "?to=PLN", "?from=USD&to=PLN&amount=-5", "?from=USD&to=PLN&amount=1e20", "?from=USD&to=PLN&amount=nan"} {
		if _, err := s.Fetch(context.Background(), FetchRequest{URL: ecbRatesAddress + query}); !errors.Is(err, ErrFetchNoRate) {
			t.Errorf("%s: error = %v, want ErrFetchNoRate", query, err)
		}
	}
}

func TestECBRatesOutliveAnOutage(t *testing.T) {
	var calls atomic.Int32
	var up atomic.Bool
	s := ecbServer(t, &calls, &up)
	address := ecbRatesAddress + "?from=USD&to=PLN"

	if _, err := s.Fetch(context.Background(), FetchRequest{URL: address}); !errors.Is(err, ErrFetchPageStatus) {
		t.Fatalf("with no file yet the error must say so: %v", err)
	}
	up.Store(true)
	if _, err := s.Fetch(context.Background(), FetchRequest{URL: address}); err != nil {
		t.Fatal(err)
	}
	up.Store(false)
	s.ecbRates.fetched = s.ecbRates.fetched.Add(-2 * ecbRatesFor)
	got, err := s.Fetch(context.Background(), FetchRequest{URL: address})
	if err != nil || got.Card.AsOf != "2026-11-16" || calls.Load() != 3 {
		t.Errorf("an old file must still answer, with its day, while the ECB is down: %+v %v (calls %d)", got.Card, err, calls.Load())
	}
}

func TestECBRatesAreReadOnceForEveryoneWaiting(t *testing.T) {
	const callers = 4
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		time.Sleep(300 * time.Millisecond)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	client := New(allowAnyAddr)
	client.ecbRates = newECBRatesCache(server.URL)
	read := func() {
		if _, err := client.ecbRates.get(context.Background(), client); !errors.Is(err, ErrFetchPageStatus) {
			t.Errorf("err = %v, want ErrFetchPageStatus", err)
		}
	}

	var waiting sync.WaitGroup
	for range callers {
		waiting.Go(read)
	}
	waiting.Wait()
	if calls.Load() != 1 {
		t.Errorf("%d callers at once read the file %d times, want 1", callers, calls.Load())
	}
	read()
	if calls.Load() != 2 {
		t.Errorf("a later caller must try again: %d reads, want 2", calls.Load())
	}
}

func TestFormatAmount(t *testing.T) {
	cases := map[float64]string{250: "250", 999.414: "999.41", 1234567.5: "1,234,567.50", 0.5: "0.50", 1000: "1,000"}
	for v, want := range cases {
		if got := formatAmount(v); got != want {
			t.Errorf("formatAmount(%v) = %q, want %q", v, got, want)
		}
	}
}
