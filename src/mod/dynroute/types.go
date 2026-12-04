// Package dynroute implements dynamic Host-based routing for Zoraxy.
//
// Design notes (see design/phase2-dynamic-routing-design.md):
//   - Lua only computes a route description; it never performs HTTP forwarding.
//   - Every security check happens before an upstream connection is dialed.
//   - Static host routes always win; this package is consulted only on a miss.
package dynroute

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// MatchType is kept only for backwards compatibility with existing config
// files. Rules no longer match Hosts themselves; a rule is a named script that
// must be bound to a Proxy Host.
type MatchType string

const (
	MatchLua MatchType = "lua"
)

// ScriptVersion is an immutable, user-visible revision of a Lua script.
type ScriptVersion struct {
	Version   int    `json:"version"`
	Source    string `json:"source"`
	Checksum  string `json:"checksum"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"createdAt"`
}

// Rule is a named Lua script. It does not match Hosts: a Proxy Host binds to a
// rule explicitly (HTTP Proxy -> Dynamic Route), and the script decides the
// upstream for that Host.
//
// Transport settings can be baked into the rule here, but anything the script
// returns at request time wins.
type Rule struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Description   string           `json:"description,omitempty"`
	Enabled       bool             `json:"enabled"`
	Versions      []*ScriptVersion `json:"versions"`
	ActiveVersion int              `json:"activeVersion"`
	// AllowNoAuth lets this rule request auth=false. It is further gated by
	// AuthConfig.AdminNoAuthHosts, so a client can never force it.
	AllowNoAuth bool  `json:"allowNoAuth"`
	UpdatedAt   int64 `json:"updatedAt"`

	// ---- Transport (mirrors Zoraxy ProxyEndpoint options) ----
	Upstream            string `json:"upstream,omitempty"`       // display + fallback IP:port
	Scheme              string `json:"scheme,omitempty"`         // http | https
	SkipTLSVerify       bool   `json:"tlsSkipVerify,omitempty"`  // accept self-signed upstream cert
	ForceHTTP11         bool   `json:"forceHttp11,omitempty"`    // disable HTTP/2 to upstream
	AllowWebSocket      bool   `json:"websocket,omitempty"`      // allow Upgrade/WebSocket
	WebsocketTimeoutSec int    `json:"websocketTimeout,omitempty"`
	ResponseTimeoutSec  int    `json:"responseTimeout,omitempty"` // upstream header timeout
	PreserveHostHeader  bool   `json:"preserveHostHeader,omitempty"`
	DisableCompression  bool   `json:"disableCompression,omitempty"`

	// ---- Request / response header rules ----
	RequestHeaders     map[string]string `json:"requestHeaders,omitempty"`  // set upstream headers
	RequestRemove      []string          `json:"requestRemove,omitempty"`   // strip before upstream
	ResponseHeaders    map[string]string `json:"responseHeaders,omitempty"` // set client headers
	ResponseRemove     []string          `json:"responseRemove,omitempty"`

	// ---- Authentication ----
	AuthMode  string `json:"authMode,omitempty"`  // "" (global) | "require" | "off"
	TinyAuthEndpoint string `json:"tinyauthEndpoint,omitempty"` // override global endpoint
	TinyAuthTimeoutMs int   `json:"tinyauthTimeout,omitempty"`

	// ---- Security ----
	AllowedUpstreamSubnets []string `json:"allowedSubnets,omitempty"` // narrows the global list
	MaxRequestBytes        int64    `json:"maxRequestBytes,omitempty"`
}

// AuthConfig holds the TinyAuth integration settings.
type AuthConfig struct {
	Enabled          bool     `json:"enabled"`
	Endpoint         string   `json:"endpoint"`
	TimeoutMs        int      `json:"timeoutMs"`
	TrustedHeaders   []string `json:"trustedHeaders"`
	AdminNoAuthHosts []string `json:"adminNoAuthHosts"`
}

// Config is the on-disk configuration (conf/dynroute.json).
type Config struct {
	Enabled           bool       `json:"enabled"`
	Rules             []*Rule    `json:"rules"`
	Auth              AuthConfig `json:"auth"`
	MaxHostLen        int        `json:"maxHostLen"`
	LuaTimeoutMs      int        `json:"luaTimeoutMs"`
	AllowedSubnets    []string   `json:"allowedSubnets"`
	AllowIPv6         bool       `json:"allowIpv6"`
	MaxIdleConns      int        `json:"maxIdleConns"`
	SkipTLSValidation bool       `json:"skipTlsValidation"`
}

// ResolvedRoute is the validated output of a Lua script / rule.
// It contains no identity or authentication result and is safe to cache.
type ResolvedRoute struct {
	Upstream     string            `json:"upstream"`
	Scheme       string            `json:"scheme"`
	AuthRequired bool              `json:"auth"`
	RuleID       string            `json:"ruleId"`
	Version      int               `json:"version"`
	Headers      map[string]string `json:"headers,omitempty"`
	// Transport options.
	SkipTLSVerify       bool `json:"tlsSkipVerify,omitempty"`
	ForceHTTP11         bool `json:"forceHttp11,omitempty"`
	AllowWebSocket      bool `json:"websocket,omitempty"`
	WebsocketTimeoutSec int  `json:"websocketTimeout,omitempty"`
	ResponseTimeoutSec  int  `json:"responseTimeout,omitempty"`
	PreserveHostHeader  bool `json:"preserveHostHeader,omitempty"`
	DisableCompression  bool `json:"disableCompression,omitempty"`
	// Header rules applied around the upstream hop.
	RequestRemove   []string          `json:"requestRemove,omitempty"`
	ResponseHeaders map[string]string `json:"responseHeaders,omitempty"`
	ResponseRemove  []string          `json:"responseRemove,omitempty"`
	// MaxRequestBytes rejects a body larger than this before forwarding.
	MaxRequestBytes int64 `json:"maxRequestBytes,omitempty"`

	// ---- Response rewriting (nginx: proxy_redirect / proxy_cookie_*) ----
	// Redirect rewrites the upstream Location header.
	Redirect *RedirectRewrite `json:"redirect,omitempty"`
	// CookieDomain rewrites the Domain attribute of Set-Cookie.
	CookieDomain string `json:"cookieDomain,omitempty"`
	// CookiePath rewrites the Path attribute of Set-Cookie.
	CookiePath string `json:"cookiePath,omitempty"`

	// ---- Error handling (nginx: proxy_intercept_errors) ----
	// InterceptErrors turns upstream 5xx into the local error page below.
	InterceptErrors bool `json:"interceptErrors,omitempty"`
	// ErrorPage is the body returned when a 5xx is intercepted.
	ErrorPage string `json:"errorPage,omitempty"`
	// ErrorStatus is the status returned instead of the upstream 5xx.
	ErrorStatus int `json:"errorStatus,omitempty"`

	// RealIPHeader adds X-Real-IP with the client address when true.
	RealIPHeader bool `json:"realIp,omitempty"`
	// HostHeader overrides the Host header sent upstream (nginx: proxy_set_header Host).
	// It takes precedence over PreserveHostHeader. Host is req.Host in Go, not a
	// normal header, so it cannot be set through the headers table.
	HostHeader string `json:"hostHeader,omitempty"`
	// StripPrefix removes a leading path prefix before forwarding
	// (nginx: rewrite ^/prefix(?:/|$)(.*)$ /$1 break).
	StripPrefix string `json:"stripPrefix,omitempty"`
	// TLSServerName sets the TLS SNI / certificate name for an https upstream
	// (nginx: proxy_ssl_name). Empty uses the upstream address.
	TLSServerName string `json:"tlsServerName,omitempty"`
	// TinyAuth overrides the global TinyAuth endpoint for this route. It can
	// only be set by an administrator controlled script or rule, never by a
	// client request.
	TinyAuth *TinyAuthOverride `json:"tinyauth,omitempty"`
	// Reject lets a script perform its own authorization: when set, the request
	// is answered directly with this status/headers/body (or redirect) and never
	// forwarded. This is the Lua-side auth path, independent of TinyAuth and of
	// the -i flag. Scripts that use it are Dynamic (not cached).
	Reject *RejectResponse `json:"reject,omitempty"`
	// Dynamic is true when the script reads request headers or emits headers.
	// Such results are request-specific and must not be cached.
	Dynamic bool `json:"dynamic"`
}

// RejectResponse is a script-authored HTTP response used to refuse a request
// before any upstream connection is dialed. It is how a script implements its
// own authorization without involving TinyAuth.
type RejectResponse struct {
	Status  int               `json:"status"`            // default 403
	Headers map[string]string `json:"headers,omitempty"` // response headers
	Body    string            `json:"body,omitempty"`    // response body
	// Redirect, when set, sends a 302 to this location (overrides Status/Body).
	Redirect string `json:"redirect,omitempty"`
}

// RedirectRewrite maps an upstream Location prefix to a public prefix.
type RedirectRewrite struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// TinyAuthOverride lets a Lua script (or rule) select the TinyAuth endpoint
// and timeout for a single route.
type TinyAuthOverride struct {
	Endpoint  string `json:"endpoint"`
	TimeoutMs int    `json:"timeoutMs"`
}

// AuthResult is the outcome of a TinyAuth authorization call.
type AuthResult struct {
	Allowed         bool
	Status          int
	Identity        map[string]string
	SetCookies      []string
	WWWAuthenticate string
	Redirect        string
}

// DefaultConfig returns a safe, usable default configuration.
func DefaultConfig() *Config {
	return &Config{
		// Opt-in: a fresh install behaves exactly like original Zoraxy.
		Enabled:      false,
		Rules:        []*Rule{DefaultRule()},
		Auth: AuthConfig{
			Enabled:        true,
			Endpoint:       "http://tinyauth:3000/api/auth/traefik",
			TimeoutMs:      5000,
			TrustedHeaders: []string{"Remote-User", "Remote-Email", "Remote-Name", "Remote-Groups", "Remote-Sub"},
			// auth=false is ONLY honoured for these admin-configured hosts.
			AdminNoAuthHosts: []string{"public.example.com"},
		},
		MaxHostLen:     253,
		LuaTimeoutMs:   20,
		AllowedSubnets: []string{"127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowIPv6:      false,
		MaxIdleConns:   256,
	}
}

// DefaultRule returns the script used by the "default" rule.
func DefaultRule() *Rule {
	return &Rule{
		ID:            "default",
		Name:          "Default script",
		Description:   "Decodes IP+Port encoded hosts (192-168-1-2-8080.example.com).",
		Enabled:       true,
		Versions:      []*ScriptVersion{{Version: 1, Source: DefaultScript, Note: "built-in default", CreatedAt: 1}},
		ActiveVersion: 1,
		AllowNoAuth:   true,
	}
}

// NormalizeConfig fills in missing values and validates every rule.
func NormalizeConfig(c *Config) error {
	if c == nil {
		return errors.New("nil config")
	}
	if c.MaxHostLen <= 0 || c.MaxHostLen > 253 {
		c.MaxHostLen = 253
	}
	if c.LuaTimeoutMs <= 0 {
		c.LuaTimeoutMs = 20
	}
	if c.MaxIdleConns <= 0 {
		c.MaxIdleConns = 256
	}
	if c.Auth.TimeoutMs <= 0 {
		c.Auth.TimeoutMs = 5000
	}
	if c.Auth.Endpoint == "" {
		c.Auth.Endpoint = "http://tinyauth:3000/api/auth/traefik"
	}
	if len(c.Auth.TrustedHeaders) == 0 {
		c.Auth.TrustedHeaders = DefaultConfig().Auth.TrustedHeaders
	}
	if len(c.AllowedSubnets) == 0 {
		c.AllowedSubnets = DefaultConfig().AllowedSubnets
	}
	seen := make(map[string]struct{})
	for _, rule := range c.Rules {
		if rule == nil {
			return errors.New("nil rule")
		}
		if rule.ID == "" {
			return errors.New("rule with empty id")
		}
		if _, dup := seen[rule.ID]; dup {
			return fmt.Errorf("duplicate rule id: %s", rule.ID)
		}
		seen[rule.ID] = struct{}{}
		if len(rule.Versions) == 0 {
			rule.Versions = []*ScriptVersion{{Version: 1, Source: DefaultScript, Note: "built-in default"}}
		}
		if rule.ActiveVersion <= 0 {
			rule.ActiveVersion = rule.Versions[len(rule.Versions)-1].Version
		}
		found := false
		for _, v := range rule.Versions {
			if v.Version == rule.ActiveVersion {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("rule %s: active version %d not found", rule.ID, rule.ActiveVersion)
		}
	}
	return nil
}

// ActiveSource returns the source of the currently active script version.
func (r *Rule) ActiveSource() string {
	for _, v := range r.Versions {
		if v.Version == r.ActiveVersion {
			return v.Source
		}
	}
	return ""
}

// FindRule looks up a rule by ID.
func (c *Config) FindRule(id string) *Rule {
	for _, r := range c.Rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// NormalizeHost validates and canonicalizes an inbound Host value.
// It rejects anything outside a strict DNS-label character set before Lua runs.
func NormalizeHost(raw string, maxLen int) (string, error) {
	if raw == "" {
		return "", errors.New("empty host")
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || len(h) > maxLen {
		return "", errors.New("host length out of range")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid host label")
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
				continue
			}
			return "", errors.New("invalid character in host")
		}
	}
	return h, nil
}

// ParseUpstream parses an "ip:port" literal. DNS names are intentionally
// rejected so that no DNS resolution (and therefore no rebinding) can occur.
func ParseUpstream(s string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("upstream must be ip:port: %w", err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "", 0, errors.New("upstream must be an IP literal, not a domain")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("invalid upstream port")
	}
	return ip.String(), port, nil
}
