package dynamicproxy

import (
	"strings"
	"sync"
	"testing"
)

func TestIsZorxAuthProtectedHost(t *testing.T) {
	newRouter := func(endpoints ...*ProxyEndpoint) *Router {
		router := &Router{ProxyEndpoints: &sync.Map{}}
		for _, ep := range endpoints {
			router.ProxyEndpoints.Store(strings.ToLower(ep.RootOrMatchingDomain), ep)
		}
		return router
	}
	endpoint := func(method AuthMethod, domain string, aliases ...string) *ProxyEndpoint {
		return &ProxyEndpoint{
			RootOrMatchingDomain:   domain,
			MatchingDomainAlias:    aliases,
			AuthenticationProvider: &AuthenticationProvider{AuthMethod: method},
		}
	}

	disabled := endpoint(AuthMethodZorxAuth, "disabled.example.com")
	disabled.Disabled = true
	router := newRouter(
		endpoint(AuthMethodZorxAuth, "App.example.com", "alias.example.net", "*.wild-alias.example.net"),
		endpoint(AuthMethodZorxAuth, "*.apps.example.com"),
		endpoint(AuthMethodNone, "public.apps.example.com"),
		endpoint(AuthMethodBasic, "basic.example.com"),
		&ProxyEndpoint{RootOrMatchingDomain: "noprovider.example.com"},
		disabled,
	)
	for host, want := range map[string]bool{
		"app.example.com":              true,
		"APP.EXAMPLE.COM":              true,
		"alias.example.net":            true,
		"x.wild-alias.example.net":     true,
		"one.apps.example.com":         true,
		"public.apps.example.com":      false, // exact rule without ZorxAuth wins over the wildcard
		"basic.example.com":            false,
		"noprovider.example.com":       false,
		"disabled.example.com":         false,
		"evil.com":                     false,
		"app.example.com.evil.com":     false,
		"one.apps.example.com.evil.io": false,
		"":                             false,
	} {
		if got := router.IsZorxAuthProtectedHost(host); got != want {
			t.Errorf("IsZorxAuthProtectedHost(%q) = %v, want %v", host, got, want)
		}
	}

	// A catch-all rule routes any host but does not vouch for it, unlike its explicit aliases
	catchAll := newRouter(endpoint(AuthMethodZorxAuth, "*", "app.example.com"))
	if catchAll.IsZorxAuthProtectedHost("evil.com") {
		t.Errorf("catch-all rule must not make evil.com a trusted host")
	}
	if !catchAll.IsZorxAuthProtectedHost("app.example.com") {
		t.Errorf("explicit alias of a catch-all rule should be trusted")
	}
}

func TestWildcardStaysInDomain(t *testing.T) {
	for pattern, want := range map[string]bool{
		"app.example.com":    true,
		"*.example.com":      true,
		"app-?.example.com":  true,
		"*.*.example.com":    true,
		"[ab].example.com":   true,
		"*.example.co.uk":    true,
		"*.me.duckdns.org":   true,
		"*.lan":              true,
		"*.home.arpa":        true,
		"*":                  false,
		"*.*":                false,
		"*.com":              false,
		"*.co.uk":            false,
		"*.duckdns.org":      false,
		"app.*":              false,
		"*example.com":       false, // matches evilexample.com
		"app.example.*":      false,
		"app.example.com*":   false,
		"app.*.com":          false,
		"app.example.[cn]o?": false,
	} {
		if got := wildcardStaysInDomain(pattern); got != want {
			t.Errorf("wildcardStaysInDomain(%q) = %v, want %v", pattern, got, want)
		}
	}
}
