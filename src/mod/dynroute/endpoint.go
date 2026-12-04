package dynroute

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jellydator/ttlcache/v3"
)

// ErrNoDynamicTarget is returned when a dynamic endpoint has no upstream.
var ErrNoDynamicTarget = errors.New("no dynamic target resolved")

var errNoMatch = errors.New("dynamic route script returned no upstream")

// EndpointTarget is the validated upstream for a dynamic ProxyEndpoint.
type EndpointTarget struct {
	Upstream       string
	Scheme         string
	SkipTLSVerify  bool
	ForceHTTP11    bool
	AllowWebSocket bool
	Headers        map[string]string
	Handler        http.Handler
}

// ResolveForEndpoint resolves the upstream for a Proxy Host that is bound to
// the given rule. The Host has already matched a configured Proxy Host, so all
// other ProxyEndpoint features (access control, rate limit, CAPTCHA, auth,
// logging, statistics) run in the normal pipeline; only the target is dynamic.
func (e *Engine) ResolveForEndpoint(ruleID, host string, r *http.Request) (*EndpointTarget, error) {
	e.mu.RLock()
	cfg, luaEngine, validator := e.config, e.lua, e.validator
	e.mu.RUnlock()
	if cfg == nil || !cfg.Enabled || luaEngine == nil || validator == nil {
		return nil, errNotReady
	}
	// Callers pass r.Host, which may include the port (host:8443).
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	normalized, err := NormalizeHost(host, cfg.MaxHostLen)
	if err != nil {
		return nil, err
	}
	rule := cfg.FindRule(ruleID)
	if rule == nil {
		return nil, errRuleNotFound
	}
	if !rule.Enabled {
		return nil, ErrNoDynamicTarget
	}
	script, err := luaEngine.Get(rule)
	if err != nil {
		return nil, err
	}

	// Host->route is a pure function of the host for non-Dynamic scripts, so
	// memoize it. Dynamic scripts read request headers and are never cached.
	var route *ResolvedRoute
	cacheKey := rule.ID + "|" + strconv.Itoa(rule.ActiveVersion) + "|" + normalized
	if !script.Dynamic {
		if item := e.routeCache.Get(cacheKey); item != nil {
			route = cloneRoute(item.Value())
		}
	}
	if route == nil {
		var headers http.Header
		if r != nil {
			headers = r.Header
		}
		timeout := time.Duration(cfg.LuaTimeoutMs) * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		route, err = luaEngine.Execute(ctx, script, normalized, headers, timeout)
		if err != nil || route == nil {
			return nil, errNoMatch
		}
		if route.Reject == nil && route.Upstream == "" {
			return nil, errNoMatch
		}
		if !script.Dynamic {
			// Cache the raw script output (pre-merge); merge mutates slices.
			e.routeCache.Set(cacheKey, cloneRoute(route), ttlcache.DefaultTTL)
		}
	}
	if route.Reject == nil {
		mergeRuleDefaults(route, rule)
	}
	route.RuleID = rule.ID
	route.Version = rule.ActiveVersion
	if route.Reject == nil {
		if err := validator.Validate(route, cfg); err != nil {
			return nil, err
		}
	}

	// Auth is NEVER cached: only the decision "does this route require auth"
	// is part of the resolved route; the actual check runs per request.
	// - forwardAuth (shared Zoraxy Forward Auth) is preferred when wired in;
	// - otherwise the built-in TinyAuthProvider is used.
	// Auth.Enabled is the master switch: when false, auth=true routes are treated
	// as no-auth.
	authProvider := e.auth
	forwardAuth := e.forwardAuth
	allowNoAuth := IsNoAuthPermitted(normalized, rule, cfg)
	if !cfg.Auth.Enabled {
		allowNoAuth = true
	}

	target := &EndpointTarget{
		Upstream:       route.Upstream,
		Scheme:         route.Scheme,
		SkipTLSVerify:  route.SkipTLSVerify,
		ForceHTTP11:    route.ForceHTTP11,
		AllowWebSocket: route.AllowWebSocket,
		Headers:        route.Headers,
	}
	target.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// 1. Lua-side auth: a script may answer the request itself.
		if route.Reject != nil {
			writeReject(w, req, route.Reject)
			return
		}
		// Always strip client-forged identity/forwarding headers before they can
		// reach the upstream, regardless of whether auth runs.
		StripClientIdentityHeaders(req)
		// 2. Per-request auth. Lua declares auth=true/false; -i / whitelist skip.
		if route.AuthRequired && !allowNoAuth {
			if forwardAuth != nil {
				// Shared Zoraxy Forward Auth writes denial responses itself and
				// returns nil when the request may proceed.
				if err := forwardAuth.Authenticate(w, req); err != nil {
					return
				}
			} else {
				if authProvider == nil {
					http.Error(w, "auth provider unavailable", http.StatusServiceUnavailable)
					return
				}
				res, err := authProvider.Authorize(req.Context(), req, normalized, route)
				if err != nil || res == nil || !res.Allowed {
					writeAuthResult(w, req, res)
					return
				}
				ApplyIdentity(req, res, authProvider.TrustedHeaders)
				for _, c := range res.SetCookies {
					w.Header().Add("Set-Cookie", c)
				}
			}
		}
		// 3. Forward to the (possibly cached) upstream.
		for name, value := range route.Headers {
			if setScriptHeader(map[string]string{}, name, value) {
				req.Header.Set(name, value)
			}
		}
		e.proxyFor().ServeHTTP(w, req, route, normalized)
	})
	return target, nil
}

// writeReject writes a script-authored rejection response.
func writeReject(w http.ResponseWriter, req *http.Request, rej *RejectResponse) {
	if rej.Redirect != "" {
		http.Redirect(w, req, rej.Redirect, http.StatusFound)
		return
	}
	for k, v := range rej.Headers {
		w.Header().Set(k, v)
	}
	status := rej.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	if rej.Body != "" && w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.WriteHeader(status)
	if rej.Body != "" {
		_, _ = w.Write([]byte(rej.Body))
	}
}

// writeAuthResult turns a TinyAuth failure into an HTTP response. It fails
// closed: a nil result or unknown status becomes 503.
func writeAuthResult(w http.ResponseWriter, req *http.Request, res *AuthResult) {
	if res == nil {
		http.Error(w, "unauthorized", http.StatusServiceUnavailable)
		return
	}
	for _, c := range res.SetCookies {
		w.Header().Add("Set-Cookie", c)
	}
	if res.WWWAuthenticate != "" {
		w.Header().Set("WWW-Authenticate", res.WWWAuthenticate)
	}
	if res.Redirect != "" {
		http.Redirect(w, req, res.Redirect, http.StatusFound)
		return
	}
	status := res.Status
	if status == 0 {
		status = http.StatusUnauthorized
	}
	http.Error(w, http.StatusText(status), status)
}

func (e *Engine) proxyFor() *Proxy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.proxy
}

// mergeRuleDefaults fills transport/auth settings from the rule without
// overriding anything the script explicitly returned.
func mergeRuleDefaults(route *ResolvedRoute, rule *Rule) {
	if route.Upstream == "" && rule.Upstream != "" {
		route.Upstream = rule.Upstream
	}
	if route.Scheme == "" && rule.Scheme != "" {
		route.Scheme = rule.Scheme
	}
	route.SkipTLSVerify = route.SkipTLSVerify || rule.SkipTLSVerify
	route.ForceHTTP11 = route.ForceHTTP11 || rule.ForceHTTP11
	route.AllowWebSocket = route.AllowWebSocket || rule.AllowWebSocket
	if route.WebsocketTimeoutSec == 0 {
		route.WebsocketTimeoutSec = rule.WebsocketTimeoutSec
	}
	if route.ResponseTimeoutSec == 0 {
		route.ResponseTimeoutSec = rule.ResponseTimeoutSec
	}
	route.PreserveHostHeader = route.PreserveHostHeader || rule.PreserveHostHeader
	route.DisableCompression = route.DisableCompression || rule.DisableCompression
	if route.TinyAuth == nil && rule.TinyAuthEndpoint != "" {
		route.TinyAuth = &TinyAuthOverride{Endpoint: rule.TinyAuthEndpoint, TimeoutMs: rule.TinyAuthTimeoutMs}
	}
	switch rule.AuthMode {
	case "require":
		route.AuthRequired = true
	case "off":
		route.AuthRequired = false
	}
	if len(route.Headers) == 0 {
		route.Headers = map[string]string{}
	}
	for k, v := range rule.RequestHeaders {
		if _, exists := route.Headers[k]; !exists {
			route.Headers[k] = v
		}
	}
	route.RequestRemove = append(route.RequestRemove, rule.RequestRemove...)
	if len(route.ResponseHeaders) == 0 {
		route.ResponseHeaders = rule.ResponseHeaders
	}
	route.ResponseRemove = append(route.ResponseRemove, rule.ResponseRemove...)
	if route.MaxRequestBytes == 0 {
		route.MaxRequestBytes = rule.MaxRequestBytes
	}
}

// cloneRoute returns a deep copy safe to hand to concurrent requests. The
// cache stores one shared copy; every hit clones so mergeRuleDefaults (which
// appends to slices) never mutates the cached value.
func cloneRoute(r *ResolvedRoute) *ResolvedRoute {
	if r == nil {
		return nil
	}
	c := *r
	if r.Headers != nil {
		c.Headers = make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			c.Headers[k] = v
		}
	}
	if r.ResponseHeaders != nil {
		c.ResponseHeaders = make(map[string]string, len(r.ResponseHeaders))
		for k, v := range r.ResponseHeaders {
			c.ResponseHeaders[k] = v
		}
	}
	c.RequestRemove = append([]string(nil), r.RequestRemove...)
	c.ResponseRemove = append([]string(nil), r.ResponseRemove...)
	if r.TinyAuth != nil {
		ta := *r.TinyAuth
		c.TinyAuth = &ta
	}
	if r.Redirect != nil {
		rd := *r.Redirect
		c.Redirect = &rd
	}
	if r.Reject != nil {
		rj := *r.Reject
		if r.Reject.Headers != nil {
			rj.Headers = make(map[string]string, len(r.Reject.Headers))
			for k, v := range r.Reject.Headers {
				rj.Headers[k] = v
			}
		}
		c.Reject = &rj
	}
	return &c
}

// UpstreamHostOf strips the port from an upstream address.
func UpstreamHostOf(upstream string) string {
	if i := strings.LastIndex(upstream, ":"); i > 0 {
		return upstream[:i]
	}
	return upstream
}
