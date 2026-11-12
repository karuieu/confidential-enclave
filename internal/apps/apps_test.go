package apps

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"karui/enclave/internal/relay"
)

const testRedirect = "https://karui.eu/connectors/callback"

// recorder stands in for the relay and keeps the last request it was given.
type recorder struct{ got relay.Request }

func (r *recorder) Forward(_ context.Context, request relay.Request) (relay.Response, error) {
	r.got = request
	return relay.Response{Status: 200, ContentType: "application/json", Body: `{"access_token":"token"}`}, nil
}

func newStore(t *testing.T) (*Store, *recorder) {
	t.Helper()
	sent := &recorder{}
	store := NewStore(sent)
	config := Config{RedirectURI: testRedirect, Apps: map[string]App{"github": {ClientID: "id", ClientSecret: "secret"}}}
	if err := store.Set(config); err != nil {
		t.Fatal(err)
	}
	return store, sent
}

func TestCodeIsExchangedWithTheAppsSecret(t *testing.T) {
	store, sent := newStore(t)
	request := TokenRequest{App: "github", GrantType: "authorization_code", Code: "code", CodeVerifier: "verifier", RedirectURI: testRedirect}

	reply, err := store.Exchange(context.Background(), request)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if reply.Body != `{"access_token":"token"}` {
		t.Errorf("reply = %+v", reply)
	}
	if sent.got.URL != "https://github.com/login/oauth/access_token" || sent.got.Method != "POST" {
		t.Errorf("sent to %s %s", sent.got.Method, sent.got.URL)
	}
	form, _ := url.ParseQuery(sent.got.Body)
	want := url.Values{
		"client_id": {"id"}, "client_secret": {"secret"}, "grant_type": {"authorization_code"},
		"code": {"code"}, "code_verifier": {"verifier"}, "redirect_uri": {testRedirect},
	}
	if form.Encode() != want.Encode() {
		t.Errorf("form = %v, want %v", form, want)
	}
}

func TestRefreshTokenIsExchanged(t *testing.T) {
	store, sent := newStore(t)
	if _, err := store.Exchange(context.Background(), TokenRequest{App: "github", GrantType: "refresh_token", RefreshToken: "refresh"}); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	form, _ := url.ParseQuery(sent.got.Body)
	if form.Get("refresh_token") != "refresh" || form.Get("client_secret") != "secret" || form.Has("code") {
		t.Errorf("form = %v", form)
	}
}

func TestExchangeRefusesWhatItCannotStandBehind(t *testing.T) {
	store, sent := newStore(t)
	code := TokenRequest{App: "github", GrantType: "authorization_code", Code: "code", CodeVerifier: "verifier", RedirectURI: testRedirect}
	with := func(change func(*TokenRequest)) TokenRequest {
		request := code
		change(&request)
		return request
	}
	cases := map[string]struct {
		request TokenRequest
		want    error
	}{
		"app without a secret":    {with(func(r *TokenRequest) { r.App = "slack" }), ErrUnknownApp},
		"app Karui does not know": {with(func(r *TokenRequest) { r.App = "evil" }), ErrUnknownApp},
		"another redirect":        {with(func(r *TokenRequest) { r.RedirectURI = "https://evil.example/callback" }), ErrInvalidRequest},
		"no code":                 {with(func(r *TokenRequest) { r.Code = "" }), ErrInvalidRequest},
		"no verifier":             {with(func(r *TokenRequest) { r.CodeVerifier = "" }), ErrInvalidRequest},
		"no refresh token":        {TokenRequest{App: "github", GrantType: "refresh_token"}, ErrInvalidRequest},
		"another grant":           {with(func(r *TokenRequest) { r.GrantType = "client_credentials" }), ErrInvalidRequest},
	}
	for name, c := range cases {
		if _, err := store.Exchange(context.Background(), c.request); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	if sent.got.URL != "" {
		t.Errorf("a refused exchange was sent to %s", sent.got.URL)
	}
}

func TestSetRefusesAppsItCannotUse(t *testing.T) {
	store := NewStore(&recorder{})
	for name, config := range map[string]Config{
		"no redirect":  {Apps: map[string]App{"github": {ClientID: "id", ClientSecret: "secret"}}},
		"unknown app":  {RedirectURI: testRedirect, Apps: map[string]App{"evil": {ClientID: "id", ClientSecret: "secret"}}},
		"no secret":    {RedirectURI: testRedirect, Apps: map[string]App{"github": {ClientID: "id"}}},
		"no client ID": {RedirectURI: testRedirect, Apps: map[string]App{"github": {ClientSecret: "secret"}}},
	} {
		if err := store.Set(config); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNothingIsSetUpBeforeTheBackendHandsOver(t *testing.T) {
	store := NewStore(&recorder{})
	request := TokenRequest{App: "github", GrantType: "refresh_token", RefreshToken: "refresh"}
	if _, err := store.Exchange(context.Background(), request); !errors.Is(err, ErrUnknownApp) {
		t.Errorf("err = %v, want ErrUnknownApp", err)
	}
}
