// Package apps exchanges OAuth tokens inside the enclave so the backend never sees them.
// The backend provisions client secrets after attestation on each boot.
package apps

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"

	"karui/enclave/internal/relay"
)

// Fixed endpoints keep callers from sending a client secret to an arbitrary host.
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

// Config carries credentials provisioned by the backend.
type Config struct {
	// RedirectURI is where every app sends the user back after a sign-in.
	RedirectURI string         `json:"redirect_uri"`
	Apps        map[string]App `json:"apps"`
	// SearchKey can be omitted to leave web search unconfigured.
	SearchKey string `json:"search_key,omitempty"`
}

// TokenRequest shares the wire format of the backend's OAuth exchange.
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

// NewStore expects a sender that only uses public HTTPS endpoints and refuses redirects.
func NewStore(sender sender) *Store {
	return &Store{sender: sender}
}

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

// Exchange returns the provider's response without storing or logging the tokens.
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
