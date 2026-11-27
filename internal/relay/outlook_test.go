package relay

import (
	"context"
	"net/http"
	"testing"
)

func TestPassesOutlookBodyPreference(t *testing.T) {
	const preference = `outlook.body-content-type="text"`
	server := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Prefer") != preference {
			t.Error("Outlook body preference was stripped")
		}
		w.WriteHeader(http.StatusOK)
	})
	_, err := relayFor(server).Forward(context.Background(), Request{
		URL: server.URL, Method: http.MethodGet, Headers: map[string]string{"Prefer": preference},
	})
	if err != nil {
		t.Fatalf("forward Outlook request: %v", err)
	}
}
