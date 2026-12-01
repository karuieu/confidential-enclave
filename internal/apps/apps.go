// Package apps signs users in to the apps that only accept an OAuth app
// Karui registered with them. Such an app has a client secret, and the
// exchange that uses it returns the user's tokens, so the exchange happens
// here: outside the enclave only the user's browser sees the tokens.
//
// The secrets are not in the image, which is public. The Karui backend hands
// them over after it has verified the enclave, and again after a restart.
package apps

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"

	"karui/enclave/internal/relay"
)

// The token address is fixed here and never taken from a request, because
// the client secret goes with every exchange.
var tokenURLs = map[string]string{
	"github":    "https://github.com/login/oauth/access_token",
	"google":    "https://oauth2.googleapis.com/token",
	"asana":     "https://app.asana.com/-/oauth_token",
	"hubspot":   "https://mcp.hubspot.com/oauth/v3/token",
	"slack":     "https://slack.com/api/oauth.v2.user.access",
	"microsoft": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
	"dropbox":   "https://api.dropboxapi.com/oauth2/token",
}

// The app shows these messages to the user as they are.
var (
	ErrUnknownApp     = errors.New("Signing in to this app isn't set up yet.")
	ErrInvalidRequest = errors.New("That request isn't valid.")
)

type App struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// Config is what the backend hands over.
type Config struct {
	// RedirectURI is where every app sends the user back after a sign-in.
	RedirectURI string         `json:"redirect_uri"`
	Apps        map[string]App `json:"apps"`
	// SearchKey is the web search provider's key, a secret like the apps'.
	SearchKey string `json:"search_key,omitempty"`
}

// TokenRequest has the shape the backend's own exchange took, so the app
// sends the same either way.
type TokenRequest struct {
	App          string `json:"app"`
	GrantType    string `json:"grant_type"`
	Code         string `json:"code,omitempty"`
	CodeVerifier string `json:"code_verifier,omitempty"`
	RedirectURI  string `json:"redirect_uri,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

type sender interface {
	Forward(ctx context.Context, request relay.Request) (relay.Response, error)
}

type Store struct {
	sender sender
	mu     sync.RWMutex
	config Config
}

// NewStore sends exchanges the way the relay sends connector requests: only
// to public https addresses, without following redirects.
func NewStore(sender sender) *Store {
	return &Store{sender: sender}
}

// Set replaces the apps the enclave can sign users in to.
func (s *Store) Set(config Config) error {
	if config.RedirectURI == "" {
		return ErrInvalidRequest
	}
	for id, app := range config.Apps {
		if tokenURLs[id] == "" || app.ClientID == "" || app.ClientSecret == "" {
			return ErrInvalidRequest
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.config = config
	return nil
}

// Exchange trades a sign-in code or a refresh token for tokens. It keeps and
// logs nothing: the reply goes back to the browser as the app answered.
func (s *Store) Exchange(ctx context.Context, request TokenRequest) (relay.Response, error) {
	s.mu.RLock()
	app, ok := s.config.Apps[request.App]
	redirectURI := s.config.RedirectURI
	s.mu.RUnlock()
	if !ok {
		return relay.Response{}, ErrUnknownApp
	}
	form, err := tokenForm(app, redirectURI, request)
	if err != nil {
		return relay.Response{}, err
	}
	return s.sender.Forward(ctx, relay.Request{
		URL:    tokenURLs[request.App],
		Method: http.MethodPost,
		// GitHub answers in form encoding unless asked for JSON.
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
		Body:    form.Encode(),
	})
}

func tokenForm(app App, redirectURI string, request TokenRequest) (url.Values, error) {
	form := url.Values{"client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "grant_type": {request.GrantType}}
	switch request.GrantType {
	case "authorization_code":
		if request.Code == "" || request.CodeVerifier == "" || request.RedirectURI != redirectURI {
			return nil, ErrInvalidRequest
		}
		form.Set("code", request.Code)
		form.Set("code_verifier", request.CodeVerifier)
		form.Set("redirect_uri", request.RedirectURI)
	case "refresh_token":
		if request.RefreshToken == "" {
			return nil, ErrInvalidRequest
		}
		form.Set("refresh_token", request.RefreshToken)
	default:
		return nil, ErrInvalidRequest
	}
	return form, nil
}
