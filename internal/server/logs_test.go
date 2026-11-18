package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"karui/enclave/internal/apps"
	"karui/enclave/internal/attest"
	"karui/enclave/internal/relay"
	"karui/enclave/internal/web"
)

const canary = "canary-7f3c1e"

// The enclave opens what the backend cannot read: connector calls, tokens, app secrets, searches, page addresses. A failing call is where
// someone is most likely to add a debugging log line, and the host reads the console, so every call runs with all
// log levels on and none of what it carried may reach the logs.
func TestCallsNeverLogContent(t *testing.T) {
	calls := map[string]struct {
		method  string
		account string
		params  any
	}{
		"relay to a refused address": {MethodRelay, testAccount, relay.Request{
			URL:     "https://127.0.0.1/" + canary,
			Method:  "POST",
			Headers: map[string]string{"Authorization": "Bearer " + canary},
			Body:    canary,
		}},
		"relay with a malformed address": {MethodRelay, testAccount, relay.Request{URL: "::" + canary}},
		"token for an unknown app":       {MethodToken, testAccount, apps.TokenRequest{App: canary, GrantType: "authorization_code", Code: canary}},
		"token with a refused grant":     {MethodToken, testAccount, apps.TokenRequest{App: "github", GrantType: canary, RefreshToken: canary}},
		"search that is not set up":      {MethodSearch, testAccount, web.SearchRequest{Query: canary}},
		"fetch of a refused address":     {MethodFetch, testAccount, web.FetchRequest{URL: "https://127.0.0.1/" + canary}},
		"fetch with a malformed address": {MethodFetch, testAccount, web.FetchRequest{URL: "::" + canary}},
		"weather without coordinates":    {MethodFetch, testAccount, web.FetchRequest{URL: "https://api.met.no/weatherapi/locationforecast/2.0/compact?place=" + canary}},
		"exchange rate of a bad amount":  {MethodFetch, testAccount, web.FetchRequest{URL: "https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml?from=USD&to=PLN&amount=" + canary}},
		"image on a refused address":     {MethodImage, testAccount, web.FetchRequest{URL: "https://127.0.0.1/" + canary + ".png"}},
		"malformed params":               {MethodRelay, testAccount, canary},
		"unknown method":                 {canary, testAccount, canary},
		"apps from an account":           {MethodApps, testAccount, apps.Config{RedirectURI: canary, Apps: map[string]apps.App{canary: {ClientID: canary, ClientSecret: canary}}}},
		"apps from the backend":          {MethodApps, asBackend, apps.Config{RedirectURI: canary, Apps: map[string]apps.App{"github": {ClientID: canary, ClientSecret: canary}}}},
		"call from a stranger":           {MethodRelay, "", relay.Request{URL: "https://example.com/" + canary}},
	}

	for name, c := range calls {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })

			key := newKey(t)
			handler := New(attest.Dev{}, key, testBackendPublic)
			callAs(t, handler, key.PublicKey(), asBackend, MethodApps, testApps)
			callAs(t, handler, key.PublicKey(), c.account, c.method, c.params)

			if strings.Contains(logs.String(), canary) {
				t.Errorf("content reached the logs: %q", logs.String())
			}
		})
	}
}
