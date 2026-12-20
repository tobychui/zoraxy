package dynamicproxy

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"imuslab.com/zoraxy/mod/auth/sso/forward"
	"imuslab.com/zoraxy/mod/auth/sso/oauth2"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbinc"
	"imuslab.com/zoraxy/mod/info/logger"
)

// newAuthExceptionHandler builds a handler with real but unconfigured forward auth and
// OAuth2 routers. Unconfigured, they answer 500 and report an error, which is enough to
// tell "went through the auth provider" from "bypassed it".
func newAuthExceptionHandler(t *testing.T) *ProxyHandler {
	t.Helper()
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "sysdb"), dbinc.BackendLevelDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l, err := logger.NewLogger("router", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &ProxyHandler{Parent: &Router{Option: &RouterOption{
		Logger:            l,
		ForwardAuthRouter: forward.NewAuthRouter(&forward.AuthRouterOptions{Logger: l, Database: db}),
		OAuth2Router:      oauth2.NewOAuth2Router(&oauth2.OAuth2RouterOptions{Logger: l, Database: db}),
	}}}
}

func authExceptionEndpoint(method AuthMethod, rules ...*ZorxAuthExceptionRule) *ProxyEndpoint {
	return &ProxyEndpoint{
		RootOrMatchingDomain: "app.local",
		AuthenticationProvider: &AuthenticationProvider{
			AuthMethod:             method,
			ZorxAuthExceptionRules: rules,
		},
	}
}

func prefixException(prefix string) *ZorxAuthExceptionRule {
	return &ZorxAuthExceptionRule{RuleType: AuthExceptionType_Paths, PathPattern: prefix}
}

// Exception rules must bypass the Forward Auth round trip, not only ZorxAuth
func TestForwardAuthHonoursExceptionRules(t *testing.T) {
	h := newAuthExceptionHandler(t)
	sep := authExceptionEndpoint(AuthMethodForward, prefixException("/i/"))

	cases := []struct {
		target      string
		wantHandled bool
	}{
		{"/i/token/manifest.plist", false}, // exempt, continues to the upstream
		{"/i", false},
		{"/admin", true},      // not exempt, auth provider answers
		{"/i/../admin", true}, // traversal out of the prefix
		{"/index", true},      // not a path boundary match
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "http://app.local"+c.target, nil)
		w := httptest.NewRecorder()
		if got := handleAuthProviderRouting(sep, w, r, h); got != c.wantHandled {
			t.Errorf("%s: handled = %v, want %v", c.target, got, c.wantHandled)
		}
	}
}

// Exception rules must bypass the OAuth2 login redirect
func TestOAuth2HonoursExceptionRules(t *testing.T) {
	h := newAuthExceptionHandler(t)
	sep := authExceptionEndpoint(AuthMethodOauth2, prefixException("/i/"))

	r := httptest.NewRequest(http.MethodGet, "http://app.local/i/token/app.ipa", nil)
	w := httptest.NewRecorder()
	if handleAuthProviderRouting(sep, w, r, h) {
		t.Errorf("exempt request must not be handled by the OAuth2 router (status %d)", w.Code)
	}
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("exempt request must not write a response, got %d %q", w.Code, w.Body.String())
	}

	r = httptest.NewRequest(http.MethodGet, "http://app.local/admin", nil)
	if !handleAuthProviderRouting(sep, httptest.NewRecorder(), r, h) {
		t.Errorf("non-exempt request must still go through OAuth2")
	}
}

// CIDR exceptions use the untrusted peer address unless the rule opts in
func TestForwardAuthCIDRException(t *testing.T) {
	h := newAuthExceptionHandler(t)
	sep := authExceptionEndpoint(AuthMethodForward, &ZorxAuthExceptionRule{RuleType: AuthExceptionType_CIDR, CIDR: "192.168.1.0/24"})

	r := httptest.NewRequest(http.MethodGet, "http://app.local/", nil)
	r.RemoteAddr = "192.168.1.20:5555"
	if handleAuthProviderRouting(sep, httptest.NewRecorder(), r, h) {
		t.Errorf("request from the exempt range should bypass forward auth")
	}

	r = httptest.NewRequest(http.MethodGet, "http://app.local/", nil)
	r.RemoteAddr = "10.0.0.5:5555"
	r.Header.Set("X-Real-Ip", "192.168.1.20") // spoofed, must be ignored
	if !handleAuthProviderRouting(sep, httptest.NewRecorder(), r, h) {
		t.Errorf("spoofed X-Real-Ip must not grant an exemption")
	}
}

// Without rules nothing changes
func TestForwardAuthWithoutExceptionRules(t *testing.T) {
	h := newAuthExceptionHandler(t)
	sep := authExceptionEndpoint(AuthMethodForward)
	r := httptest.NewRequest(http.MethodGet, "http://app.local/i/x", nil)
	if !handleAuthProviderRouting(sep, httptest.NewRecorder(), r, h) {
		t.Errorf("request must go through forward auth when no rule matches")
	}
}
