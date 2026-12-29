package oauth2

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"golang.org/x/oauth2"
	"imuslab.com/zoraxy/mod/info/logger"
)

// newTestOAuth2Router returns a router wired to a stub IdP whose token
// endpoint always issues the given access token.
func newTestOAuth2Router(t *testing.T, accessToken string) *OAuth2Router {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte(`{"access_token":"` + accessToken + `","token_type":"Bearer","expires_in":3600}`)); err != nil {
				t.Errorf("failed to write token response: %v", err)
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(idp.Close)

	return &OAuth2Router{options: &OAuth2RouterOptions{
		OAuth2ServerURL:           idp.URL + "/authorize",
		OAuth2TokenURL:            idp.URL + "/token",
		OAuth2UserInfoUrl:         idp.URL + "/userinfo",
		OAuth2ClientId:            "client",
		OAuth2ClientSecret:        "secret",
		OAuth2CodeChallengeMethod: "PKCE_S256",
		OAuth2ConfigCache:         ttlcache.New[string, *oauth2.Config](ttlcache.WithTTL[string, *oauth2.Config](time.Minute)),
	}}
}

func findCookie(t *testing.T, resp *http.Response, name string) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("cookie %q not set; Set-Cookie: %v", name, resp.Header.Values("Set-Cookie"))
	return nil
}

func assertCookieFlags(t *testing.T, c *http.Cookie, wantSecure bool) {
	t.Helper()
	if !c.HttpOnly {
		t.Errorf("cookie %q missing HttpOnly", c.Name)
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie %q SameSite = %v, want Lax", c.Name, c.SameSite)
	}
	if c.Secure != wantSecure {
		t.Errorf("cookie %q Secure = %v, want %v", c.Name, c.Secure, wantSecure)
	}
}

// An unreachable userinfo endpoint must send the user back to login, not panic
func TestOAuth2UserInfoUnreachable(t *testing.T) {
	ar := newTestOAuth2Router(t, "idp-access-token")
	l, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	ar.options.Logger = l
	dead := httptest.NewServer(http.NotFoundHandler())
	ar.options.OAuth2UserInfoUrl = dead.URL + "/userinfo"
	dead.Close()

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	req.AddCookie(&http.Cookie{Name: "z-token", Value: "some-token"})
	rec := httptest.NewRecorder()
	_ = ar.HandleOAuth2Auth(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 redirect to IdP", rec.Code)
	}
}

func TestOAuth2CookieFlags(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		name := "http"
		if useTLS {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			ar := newTestOAuth2Router(t, "idp-access-token")

			// Unauthenticated request: redirected to the IdP with a PKCE verifier cookie
			req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
			if useTLS {
				req.TLS = &tls.ConnectionState{}
			}
			rec := httptest.NewRecorder()
			_ = ar.HandleOAuth2Auth(rec, req)
			resp := rec.Result()
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("login redirect status = %d, want 302", resp.StatusCode)
			}
			verifier := findCookie(t, resp, "z-verifier")
			assertCookieFlags(t, verifier, useTLS)

			// Callback: token cookie issued, verifier cookie cleared
			state := url.QueryEscape("/")
			req = httptest.NewRequest(http.MethodGet, "http://app.example.com/internal/oauth2?code=abc&state="+state, nil)
			req.RequestURI = "/internal/oauth2?code=abc&state=" + state // Real servers set the path form, not the absolute URL
			if useTLS {
				req.TLS = &tls.ConnectionState{}
			}
			req.AddCookie(&http.Cookie{Name: "z-verifier", Value: verifier.Value})
			rec = httptest.NewRecorder()
			_ = ar.HandleOAuth2Auth(rec, req)
			resp = rec.Result()
			if resp.StatusCode != http.StatusTemporaryRedirect {
				t.Fatalf("callback status = %d, want 307", resp.StatusCode)
			}
			token := findCookie(t, resp, "z-token")
			if token.Value != "idp-access-token" {
				t.Fatalf("z-token value = %q, want IdP access token", token.Value)
			}
			assertCookieFlags(t, token, useTLS)
			assertCookieFlags(t, findCookie(t, resp, "z-verifier"), useTLS)
		})
	}
}
