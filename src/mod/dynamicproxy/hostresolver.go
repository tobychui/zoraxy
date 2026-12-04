package dynamicproxy

import "net/http"

// DynamicRouteResolver resolves the upstream of a dynamic ProxyEndpoint.
// The Host itself already matched a static ProxyEndpoint, so the script only
// decides where to forward to.
type DynamicRouteResolver interface {
	ResolveForEndpoint(ruleID, host string, r *http.Request) (*ResolvedUpstream, error)
}

// ResolvedUpstream is a validated target returned by a dynamic route script.
type ResolvedUpstream struct {
	Upstream       string
	Scheme         string
	SkipTLSVerify  bool
	ForceHTTP11    bool
	AllowWebSocket bool
	Headers        map[string]string
	// Handler is an optional pre-built forwarder. When nil the caller builds a
	// dpcore proxy for Upstream using the existing Zoraxy transport options.
	Handler http.Handler
}

// DynamicRouteAdapter lets the host wire dynroute.Engine into
// DynamicRouteResolver without either package importing the other.
type DynamicRouteAdapter struct {
	Resolve func(ruleID, host string, r *http.Request) (*ResolvedUpstream, error)
}

func (a *DynamicRouteAdapter) ResolveForEndpoint(ruleID, host string, r *http.Request) (*ResolvedUpstream, error) {
	if a == nil || a.Resolve == nil {
		return nil, nil
	}
	return a.Resolve(ruleID, host, r)
}
