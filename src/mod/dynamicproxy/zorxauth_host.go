package dynamicproxy

import (
	"path/filepath"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// IsZorxAuthProtectedHost reports whether hostname (without port) is routed to an
// enabled proxy endpoint that uses ZorxAuth. It is used to validate where the SSO
// gateway may send a login token.
//
// A host matched through a wildcard only counts when the wildcard stays within one
// domain. Rules such as "*" or "app.*" also match domains owned by someone else.
func (router *Router) IsZorxAuthProtectedHost(hostname string) bool {
	hostname = strings.ToLower(hostname)
	ep := router.GetProxyEndpointFromHostname(hostname)
	if ep == nil || ep.Disabled || ep.AuthenticationProvider == nil || ep.AuthenticationProvider.AuthMethod != AuthMethodZorxAuth {
		return false
	}

	// Endpoints are keyed by lower case domain, so the main domain can differ in case
	if strings.EqualFold(ep.RootOrMatchingDomain, hostname) {
		return true
	}
	for _, pattern := range append([]string{ep.RootOrMatchingDomain}, ep.MatchingDomainAlias...) {
		if match, err := filepath.Match(pattern, hostname); err == nil && match && wildcardStaysInDomain(pattern) {
			return true
		}
	}
	return false
}

// wildcardStaysInDomain reports whether every hostname matched by pattern belongs to
// the same registrable domain, e.g. "*.example.com" but not "*", "*.com" or "app.*".
// Patterns without wildcards always qualify.
func wildcardStaysInDomain(pattern string) bool {
	lastWildcard := strings.LastIndexAny(pattern, "*?[]\\")
	if lastWildcard < 0 {
		return true
	}

	// Only the labels after the one holding the last wildcard are fixed
	_, fixed, found := strings.Cut(pattern[lastWildcard+1:], ".")
	if !found || fixed == "" {
		return false
	}
	fixed = strings.ToLower(fixed)

	suffix, icann := publicsuffix.PublicSuffix(fixed)
	if fixed != suffix {
		return true
	}
	// Nothing but a suffix is fixed. That is fine for private names nobody can
	// register, like "*.lan" or "*.home.arpa" (RFC 8375)
	isPublic := icann || strings.Contains(suffix, ".")
	return !isPublic || fixed == "home.arpa"
}
