package dynroute

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// identityHeaders are never accepted from a client. They are populated only
// from the TinyAuth response before the request is sent upstream.
var identityHeaders = []string{
	"Remote-User", "Remote-Email", "Remote-Name", "Remote-Groups", "Remote-Sub",
	"X-Forwarded-User", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Uri",
}

type targetContextKey struct{}

type targetInfo struct {
	target *url.URL
	host   string
	proto  string
	route  *ResolvedRoute
}

// Proxy owns a small fixed number of shared reverse proxies. Only two
// transports exist (strict TLS and skip-verify TLS); they are shared by every
// dynamic Host, so no proxy instance or connection pool is created per Host.
type Proxy struct {
	reverseProxy         *httputil.ReverseProxy
	transport            *http.Transport
	insecureReverseProxy *httputil.ReverseProxy
	insecureTransport    *http.Transport
	wsProxy              *httputil.ReverseProxy
}

func newTransport(cfg *Config, insecure bool) *http.Transport {
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConns,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
		DisableKeepAlives:     false,
	}
	if insecure || cfg.SkipTLSValidation {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- administrator opt-in
	}
	return tr
}

func newReverseProxy(tr *http.Transport, ws bool) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: &routingTransport{base: tr},
		Director: func(req *http.Request) {
			ti, ok := req.Context().Value(targetContextKey{}).(*targetInfo)
			if !ok || ti == nil {
				return
			}
			route := ti.route
			req.URL.Scheme = ti.target.Scheme
			req.URL.Host = ti.target.Host
			if route != nil && route.StripPrefix != "" {
				stripPathPrefix(req, route.StripPrefix)
			}
			switch {
			case route != nil && route.HostHeader != "":
				req.Host = route.HostHeader
			case route == nil || !route.PreserveHostHeader:
				req.Host = ti.target.Host
			}
			req.Header.Set("X-Forwarded-Host", ti.host)
			req.Header.Set("X-Forwarded-Proto", ti.proto)
			ip := clientIP(req)
			req.Header.Set("X-Forwarded-For", ip)
			if route != nil && route.RealIPHeader {
				req.Header.Set("X-Real-IP", ip)
			}
			if route != nil {
				for _, name := range route.RequestRemove {
					req.Header.Del(name)
				}
				for name, value := range route.Headers {
					req.Header.Set(name, value)
				}
			}
		},
		FlushInterval: 100 * time.Millisecond,
		ModifyResponse: func(resp *http.Response) error {
			ti, _ := resp.Request.Context().Value(targetContextKey{}).(*targetInfo)
			if ti == nil || ti.route == nil {
				return nil
			}
			rewriteResponse(resp, ti.route)
			return nil
		},
	}
}

// NewProxy creates the shared forwarding engines.
func NewProxy(cfg *Config) *Proxy {
	tr := newTransport(cfg, false)
	insecure := newTransport(cfg, true)
	return &Proxy{
		reverseProxy:         newReverseProxy(tr, false),
		transport:            tr,
		insecureReverseProxy: newReverseProxy(insecure, false),
		insecureTransport:    insecure,
		wsProxy:              newReverseProxy(tr, true),
	}
}

// ServeHTTP forwards the request to the validated upstream. All security and
// authentication checks must already have happened before this is called.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request, route *ResolvedRoute, host string) {
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	target := &url.URL{Scheme: route.Scheme, Host: route.Upstream}
	ctx := context.WithValue(r.Context(), targetContextKey{}, &targetInfo{target: target, host: host, proto: proto, route: route})
	r = r.WithContext(ctx)

	// An Upgrade/WebSocket is only permitted when the script (or rule) enabled
	// it. Everything else is a normal HTTP proxy request.
	if isUpgradeRequest(r) && route.AllowWebSocket {
		p.wsProxy.ServeHTTP(w, r)
		return
	}
	if route.SkipTLSVerify {
		p.insecureReverseProxy.ServeHTTP(w, r)
		return
	}
	p.reverseProxy.ServeHTTP(w, r)
}

// stripPathPrefix removes a leading path prefix, mirroring nginx:
//
//	rewrite ^<prefix>(?:/|$)(.*)$ /$1 break;
//
// The root request ("<prefix>" or "<prefix>/") becomes "/".
func stripPathPrefix(req *http.Request, prefix string) {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		return
	}
	path := req.URL.Path
	if path == prefix {
		req.URL.Path = "/"
		return
	}
	if strings.HasPrefix(path, prefix+"/") {
		req.URL.Path = path[len(prefix):]
	}
}

// rewriteResponse applies nginx-style response rewriting for a route.
func rewriteResponse(resp *http.Response, route *ResolvedRoute) {
	for _, name := range route.ResponseRemove {
		resp.Header.Del(name)
	}
	for name, value := range route.ResponseHeaders {
		resp.Header.Set(name, value)
	}

	// proxy_cookie_domain / proxy_cookie_path
	if route.CookieDomain != "" || route.CookiePath != "" {
		cookies := resp.Header.Values("Set-Cookie")
		if len(cookies) > 0 {
			resp.Header.Del("Set-Cookie")
			for _, c := range cookies {
				resp.Header.Add("Set-Cookie", rewriteCookie(c, route.CookieDomain, route.CookiePath))
			}
		}
	}

	// proxy_redirect
	if route.Redirect != nil && route.Redirect.From != "" {
		if loc := resp.Header.Get("Location"); loc != "" {
			resp.Header.Set("Location", strings.Replace(loc, route.Redirect.From, route.Redirect.To, 1))
		}
	}

	// proxy_intercept_errors: replace an upstream 5xx with a local page.
	if route.InterceptErrors && resp.StatusCode >= 500 {
		status := route.ErrorStatus
		if status == 0 {
			status = http.StatusBadGateway
		}
		body := route.ErrorPage
		if body == "" {
			body = http.StatusText(status)
		}
		resp.StatusCode = status
		resp.Status = fmt.Sprintf("%d %s", status, http.StatusText(status))
		resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
		resp.Body = io.NopCloser(strings.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
}

// rewriteCookie replaces the Domain/Path attributes of a single Set-Cookie.
func rewriteCookie(cookie, domain, path string) string {
	parts := strings.Split(cookie, ";")
	for i, part := range parts[1:] {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "domain":
			if domain != "" {
				parts[i+1] = " Domain=" + domain
			}
		case "path":
			if path != "" {
				parts[i+1] = " Path=" + path
			}
		}
	}
	return strings.Join(parts, ";")
}

// routingTransport applies per-route transport options. Normal requests use
// the shared base transport and its connection pool. Only requests that need a
// per-route deadline or HTTP/1.1 get a shallow clone, which still shares the
// base connection pool (same DialContext / TLS config).
type routingTransport struct {
	base *http.Transport
}

func (t *routingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ti, _ := req.Context().Value(targetContextKey{}).(*targetInfo)
	if ti == nil || ti.route == nil {
		return t.base.RoundTrip(req)
	}
	route := ti.route
	if route.ResponseTimeoutSec > 0 {
		if _, hasDeadline := req.Context().Deadline(); !hasDeadline {
			ctx, cancel := context.WithTimeout(req.Context(), time.Duration(route.ResponseTimeoutSec)*time.Second)
			defer cancel()
			req = req.WithContext(ctx)
		}
	}
	if route.TLSServerName != "" && req.URL.Scheme == "https" {
		clone := t.base.Clone()
		if clone.TLSClientConfig == nil {
			clone.TLSClientConfig = &tls.Config{} // #nosec G402 -- InsecureSkipVerify is inherited below
		} else {
			clone.TLSClientConfig = clone.TLSClientConfig.Clone()
		}
		clone.TLSClientConfig.ServerName = route.TLSServerName
		return clone.RoundTrip(req)
	}
	if route.ForceHTTP11 {
		clone := t.base.Clone()
		clone.ForceAttemptHTTP2 = false
		clone.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		if req.URL.Scheme == "http" {
			req.Header.Set("Connection", "keep-alive")
		}
		return clone.RoundTrip(req)
	}
	return t.base.RoundTrip(req)
}

// isUpgradeRequest matches WebSocket and other HTTP Upgrade handshakes.
func isUpgradeRequest(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		(headerHasToken(r.Header.Get("Connection"), "upgrade") && r.Header.Get("Upgrade") != "")
}

func headerHasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// StripClientIdentityHeaders must be called before authentication. Anything
// the client sends in these headers is untrusted and is discarded.
func StripClientIdentityHeaders(r *http.Request) {
	for _, name := range identityHeaders {
		r.Header.Del(name)
	}
}

// ApplyScriptHeaders applies headers emitted by the Lua script to the upstream
// request. Trusted identity/forwarding headers are rejected again here.
func ApplyScriptHeaders(r *http.Request, headers map[string]string) {
	for name, value := range headers {
		if setScriptHeader(map[string]string{}, name, value) {
			r.Header.Set(name, value)
		}
	}
}

// ApplyIdentity copies ONLY the trusted headers returned by TinyAuth onto the
// outbound request. No client supplied value is ever used here.
func ApplyIdentity(r *http.Request, result *AuthResult, trusted []string) {
	for _, name := range trusted {
		if v, ok := result.Identity[name]; ok && v != "" {
			r.Header.Set(name, v)
		}
	}
}

// Close releases pooled idle connections. Called on configuration reload.
func (p *Proxy) Close() error {
	p.transport.CloseIdleConnections()
	p.insecureTransport.CloseIdleConnections()
	return nil
}
