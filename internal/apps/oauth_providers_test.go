package apps

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

func TestRegisteredConnectorTokenEndpoints(t *testing.T) {
	sent := &recorder{}
	store := NewStore(sent)
	err := store.Set(Config{RedirectURI: testRedirect, Apps: map[string]App{
		"microsoft": {ClientID: "microsoft-id", ClientSecret: "microsoft-secret"},
		"dropbox":   {ClientID: "dropbox-id", ClientSecret: "dropbox-secret"},
	}})
	if err != nil {
		t.Fatalf("configure registered apps: %v", err)
	}
	for id, endpoint := range map[string]string{
		"microsoft": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
		"dropbox":   "https://api.dropboxapi.com/oauth2/token",
	} {
		t.Run(id, func(t *testing.T) {
			_, err := store.Exchange(context.Background(), TokenRequest{
				App: id, GrantType: "authorization_code", Code: "code", CodeVerifier: "verifier", RedirectURI: testRedirect,
			})
			if err != nil {
				t.Fatalf("exchange %s authorization code: %v", id, err)
			}
			if sent.got.URL != endpoint || sent.got.Method != http.MethodPost {
				t.Fatalf("token request reached %s %s, want POST %s", sent.got.Method, sent.got.URL, endpoint)
			}
			want := url.Values{
				"client_id": {id + "-id"}, "client_secret": {id + "-secret"}, "grant_type": {"authorization_code"},
				"code": {"code"}, "code_verifier": {"verifier"}, "redirect_uri": {testRedirect},
			}
			if sent.got.Body != want.Encode() {
				t.Fatal("token exchange lost its app credentials or authorization code parameters")
			}
		})
	}
}
