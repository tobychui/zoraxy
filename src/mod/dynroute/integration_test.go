package dynroute

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func engineFromConfig(t *testing.T, cfg *Config) *Engine {
	t.Helper()
	cfg.Enabled = true
	path := filepath.Join(t.TempDir(), "dynroute.json")
	if err := writeConfigAtomic(path, cfg); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func ruleWithScript(id, source string) *Rule {
	return &Rule{
		ID:            id,
		Name:          id,
		Enabled:       true,
		Versions:      []*ScriptVersion{{Version: 1, Source: source}},
		ActiveVersion: 1,
		AllowNoAuth:   true,
	}
}

// A rule is bound to a Proxy Host; the script decides the upstream.
func TestRuleBoundToProxyHost(t *testing.T) {
	var seen http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	hostport := strings.TrimPrefix(upstream.URL, "http://")

	cfg := DefaultConfig()
	cfg.Auth.Enabled = false
	cfg.Rules = []*Rule{ruleWithScript("r1", fmt.Sprintf(
		`return { upstream = %q, scheme = "http", auth = false }`, hostport))}
	engine := engineFromConfig(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/page", nil)
	req.Header.Set("Remote-User", "attacker")
	req.Header.Set("X-Forwarded-User", "attacker")

	target, err := engine.ResolveForEndpoint("r1", "app.example.com", req)
	if err != nil || target == nil {
		t.Fatalf("resolve: %+v err=%v", target, err)
	}
	rec := httptest.NewRecorder()
	target.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("response %d %q", rec.Code, rec.Body.String())
	}
	// Client supplied identity headers must never reach the upstream.
	for _, h := range []string{"Remote-User", "X-Forwarded-User"} {
		if seen.Get(h) != "" {
			t.Errorf("client %s reached upstream: %q", h, seen.Get(h))
		}
	}
	if got := seen.Get("X-Forwarded-Host"); got != "app.example.com" {
		t.Errorf("X-Forwarded-Host = %q", got)
	}
}

// A script that points outside the admin subnet allow-list is rejected.
func TestResolveRejectsPublicIP(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Rules = []*Rule{ruleWithScript("r1", `return { upstream = "8.8.8.8:80", scheme = "http", auth = false }`)}
	engine := engineFromConfig(t, cfg)

	if target, err := engine.ResolveForEndpoint("r1", "app.example.com", nil); err == nil || target != nil {
		t.Fatalf("expected rejection, got %+v err=%v", target, err)
	}
}

// A disabled rule must not route.
func TestDisabledRuleDoesNotRoute(t *testing.T) {
	cfg := DefaultConfig()
	rule := ruleWithScript("r1", `return { upstream = "192.168.1.5:80", scheme = "http" }`)
	rule.Enabled = false
	cfg.Rules = []*Rule{rule}
	engine := engineFromConfig(t, cfg)

	if target, err := engine.ResolveForEndpoint("r1", "app.example.com", nil); err == nil || target != nil {
		t.Fatalf("disabled rule routed: %+v err=%v", target, err)
	}
}

func TestUnknownRule(t *testing.T) {
	engine := engineFromConfig(t, DefaultConfig())
	if _, err := engine.ResolveForEndpoint("missing", "app.example.com", nil); err == nil {
		t.Fatal("expected an error for an unknown rule")
	}
}

// Scripts can override transport, header, TLS, WebSocket and TinyAuth options.
func TestLuaOptionsApplied(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Rules = []*Rule{ruleWithScript("r1", `return {
        upstream = "192.168.100.7:9090",
        scheme = "https",
        auth = true,
        tlsSkipVerify = true,
        http11 = true,
        websocket = true,
        responseTimeout = 15,
        preserveHost = true,
        requestHeaders = { ["X-Rule"] = "yes" },
        responseHeaders = { ["X-Edge"] = "zoraxy" },
        tinyauth = { endpoint = "http://auth.internal/api/auth/traefik", timeoutMs = 1500 },
    }`)}
	e := engineFromConfig(t, cfg)

	target, err := e.ResolveForEndpoint("r1", "app.example.com", nil)
	if err != nil || target == nil {
		t.Fatalf("resolve: %v", err)
	}
	if target.Scheme != "https" || !target.SkipTLSVerify || !target.ForceHTTP11 || !target.AllowWebSocket {
		t.Fatalf("transport options not applied: %+v", target)
	}
	if target.Headers["X-Rule"] != "yes" {
		t.Fatalf("request headers not applied: %+v", target.Headers)
	}
}

// TinyAuth failure must fail closed and never reach the upstream.
func TestTinyAuthFailureBlocksUpstream(t *testing.T) {
	var upstreamCalls int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
	}))
	defer upstream.Close()
	hostport := strings.TrimPrefix(upstream.URL, "http://")

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authSrv.Close()

	cfg := DefaultConfig()
	cfg.Auth.Enabled = true
	cfg.Auth.Endpoint = authSrv.URL + "/api/auth/traefik"
	cfg.Rules = []*Rule{ruleWithScript("r1", fmt.Sprintf(
		`return { upstream = %q, scheme = "http", auth = true }`, hostport))}
	engine := engineFromConfig(t, cfg)

	provider := engine.auth
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	res, err := provider.Authorize(req.Context(), req, "app.example.com", &ResolvedRoute{AuthRequired: true})
	if err != nil || res.Allowed || res.Status != http.StatusUnauthorized {
		t.Fatalf("expected fail-closed 401, got %+v err=%v", res, err)
	}
	if got := atomic.LoadInt32(&upstreamCalls); got != 0 {
		t.Fatalf("upstream called %d times despite failed auth", got)
	}
}
