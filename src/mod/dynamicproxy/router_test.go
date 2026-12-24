package dynamicproxy

import (
	"sync"
	"testing"
)

func TestGetProxyEndpointUsingHostname(t *testing.T) {
	router := &Router{ProxyEndpoints: &sync.Map{}}
	for _, ep := range []*ProxyEndpoint{
		{RootOrMatchingDomain: "Example.com", MatchingDomainAlias: []string{"www.example.com", " *.alias.com", ""}},
		{RootOrMatchingDomain: "*.wild.com", Disabled: true},
	} {
		router.ProxyEndpoints.Store(ep.RootOrMatchingDomain, ep)
	}

	cases := map[string]string{
		"example.com":      "Example.com",
		" WWW.Example.com": "Example.com",
		"*.alias.com":      "Example.com",
		"*.wild.com":       "*.wild.com", // Disabled rules can be enabled again
		"foo.wild.com":     "",           // More specific than the wildcard, both can exist
		"foo.alias.com":    "",
		"foo.example.com":  "",
	}
	for hostname, want := range cases {
		got := ""
		if ep := router.GetProxyEndpointUsingHostname(hostname); ep != nil {
			got = ep.RootOrMatchingDomain
		}
		if got != want {
			t.Errorf("%q: expected rule %q, got %q", hostname, want, got)
		}
	}
}
