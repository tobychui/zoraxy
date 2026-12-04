package dynroute

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func execDefault(t *testing.T, host string) (*ResolvedRoute, error) {
	t.Helper()
	engine := NewLuaEngine()
	cs, err := engine.Compile(DefaultScript, "default")
	if err != nil {
		t.Fatalf("compile default script: %v", err)
	}
	return engine.Execute(context.Background(), cs, host, nil, 200*time.Millisecond)
}

func TestDefaultScriptExamples(t *testing.T) {
	cases := []struct {
		host     string
		upstream string
		scheme   string
		auth     bool
	}{
		{"192-168-100-2-8080.example.com", "192.168.100.2:8080", "http", true},
		{"8080.example.com", "192.168.100.1:8080", "http", true},
		{"2-8080.example.com", "192.168.100.2:8080", "http", true},
		{"192-168-100-2-8443-s.example.com", "192.168.100.2:8443", "https", true},
		{"8080-i.example.com", "192.168.100.1:8080", "http", false},
		{"192-168-100-2-8443-si.example.com", "192.168.100.2:8443", "https", false},
	}
	for _, tc := range cases {
		route, err := execDefault(t, tc.host)
		if err != nil {
			t.Fatalf("%s: %v", tc.host, err)
		}
		if route == nil {
			t.Fatalf("%s: no route returned", tc.host)
		}
		if route.Upstream != tc.upstream || route.Scheme != tc.scheme || route.AuthRequired != tc.auth {
			t.Fatalf("%s: got %+v, want %s/%s/auth=%v", tc.host, route, tc.upstream, tc.scheme, tc.auth)
		}
	}
	// A host that does not encode a port falls back to the default upstream,
	// mirroring the nginx default "$server 192.168.100.1; $port 2053".
	for _, host := range []string{"public.example.com", "app.example.com"} {
		route, err := execDefault(t, host)
		if err != nil || route == nil {
			t.Fatalf("%s: expected default route, got %+v err=%v", host, route, err)
		}
		if route.Upstream != "192.168.100.1:2053" {
			t.Fatalf("%s: default upstream = %q", host, route.Upstream)
		}
	}
}

func TestDefaultScriptHostFlags(t *testing.T) {
	route, err := execDefault(t, "8080.example.com")
	if err != nil || route == nil {
		t.Fatalf("plain: %+v err=%v", route, err)
	}
	if !route.PreserveHostHeader || route.HostHeader != "" || route.Headers["Origin"] != "" {
		t.Fatalf("plain host handling wrong: %+v", route)
	}
	// -h: Host/Origin = upstream address.
	route, err = execDefault(t, "192-168-100-2-8080-h.example.com")
	if err != nil || route == nil {
		t.Fatalf("-h: %+v err=%v", route, err)
	}
	if route.HostHeader != "192.168.100.2:8080" || route.Headers["Origin"] != "http://192.168.100.2:8080" {
		t.Fatalf("-h host handling wrong: %+v", route)
	}
	// -l: Host/Origin = loopback.
	route, err = execDefault(t, "8080-l.example.com")
	if err != nil || route == nil {
		t.Fatalf("-l: %+v err=%v", route, err)
	}
	if route.HostHeader != "127.0.0.1:8080" || route.Headers["Origin"] != "http://127.0.0.1:8080" {
		t.Fatalf("-l host handling wrong: %+v", route)
	}
	// -s sets https and SNI, and always strips the /_proxy prefix.
	route, err = execDefault(t, "8443-s.example.com")
	if err != nil || route == nil {
		t.Fatalf("-s: %+v err=%v", route, err)
	}
	if route.Scheme != "https" || route.TLSServerName != "8443-s.example.com" || !route.SkipTLSVerify {
		t.Fatalf("-s tls handling wrong: %+v", route)
	}
	if route.StripPrefix != "/_proxy" {
		t.Fatalf("stripPrefix = %q", route.StripPrefix)
	}
}

func TestNormalizeHostRejectsMaliciousInput(t *testing.T) {
	bad := []string{
		"", "a..example.com", "-bad.example.com", stringsRepeat("a", 254),
		"foo_bar.example.com", "foo\nbar.example.com", "foo\x00.example.com",
	}
	for _, h := range bad {
		if _, err := NormalizeHost(h, 253); err == nil {
			t.Errorf("expected rejection of %q", h)
		}
	}
	got, err := NormalizeHost("192-168-100-2-8080.Example.COM.", 253)
	if err != nil || got != "192-168-100-2-8080.example.com" {
		t.Fatalf("normalize got %q, err %v", got, err)
	}
}

func stringsRepeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func TestValidatorPreDialChecks(t *testing.T) {
	cfg := DefaultConfig()
	v, err := NewValidator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	valid := &ResolvedRoute{Upstream: "192.168.100.2:8080", Scheme: "http"}
	if err := v.Validate(valid, cfg); err != nil {
		t.Fatalf("valid route rejected: %v", err)
	}
	bad := []*ResolvedRoute{
		{Upstream: "8.8.8.8:80", Scheme: "http"},       // outside allowed subnet
		{Upstream: "192.168.100.2:99999", Scheme: "http"},
		{Upstream: "192.168.100.2:0", Scheme: "http"},
		{Upstream: "example.com:80", Scheme: "http"}, // DNS name: rebinding risk
		{Upstream: "192.168.100.2:80", Scheme: "ftp"},
		{Upstream: "[::1]:80", Scheme: "http"}, // IPv6 disabled
	}
	for _, route := range bad {
		if err := v.Validate(route, cfg); err == nil {
			t.Errorf("expected rejection of %+v", route)
		}
	}
}

func TestNoAuthRequiresAdminConfig(t *testing.T) {
	cfg := DefaultConfig()
	rule := DefaultRule()
	if !IsNoAuthPermitted("public.example.com", rule, cfg) {
		t.Fatal("admin-configured host should be permitted")
	}
	if IsNoAuthPermitted("secret.example.com", rule, cfg) {
		t.Fatal("unknown host must not be permitted auth=false")
	}
	rule.AllowNoAuth = false
	if IsNoAuthPermitted("public.example.com", rule, cfg) {
		t.Fatal("rule must opt in to auth=false")
	}
}

func TestLuaInfiniteLoopIsInterrupted(t *testing.T) {
	engine := NewLuaEngine()
	cs, err := engine.Compile("while true do end", "loop")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := engine.Execute(ctx, cs, "test.example.com", nil, 20*time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("infinite loop should have been interrupted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Lua loop was not interrupted")
	}
}

func TestLuaSandboxHasNoDangerousLibraries(t *testing.T) {
	for _, source := range []string{
		`os.execute("true"); return nil`,
		`io.open("/etc/passwd"); return nil`,
		`loadstring("return 1"); return nil`,
		`getfenv(1); return nil`,
	} {
		engine := NewLuaEngine()
		cs, err := engine.Compile(source, "sandbox")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Execute(context.Background(), cs, "a.example.com", nil, 100*time.Millisecond); err == nil {
			t.Errorf("expected sandbox violation for %q", source)
		}
	}
}

func TestStateIsolationBetweenRequests(t *testing.T) {
	engine := NewLuaEngine()
	source := `
if seen == nil then
    seen = true
    return { upstream = "192.168.100.1:80", scheme = "http", auth = false }
end
return { upstream = "8.8.8.8:80", scheme = "http", auth = false }
`
	cs, err := engine.Compile(source, "isolation")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		route, err := engine.Execute(context.Background(), cs, "a.example.com", nil, 100*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if route == nil || route.Upstream != "192.168.100.1:80" {
			t.Fatalf("request %d leaked state: %+v", i, route)
		}
	}
}

func TestLuaHeaderFunctions(t *testing.T) {
	source := `
local ua = zoraxy.getHeader("User-Agent")
if ua == nil or ua == "" then return nil end
-- identity headers must not be readable
if zoraxy.getHeader("Remote-User") ~= nil then return nil end
zoraxy.setHeader("X-Tenant", "acme")
return {
    upstream = "192.168.100.1:80",
    scheme = "http",
    auth = false,
    headers = { ["X-Source"] = "dynroute" }
}
`
	engine := NewLuaEngine()
	cs, err := engine.Compile(source, "headers")
	if err != nil {
		t.Fatal(err)
	}
	if !cs.Dynamic {
		t.Fatal("script using headers must be marked dynamic")
	}
	headers := http.Header{}
	headers.Set("User-Agent", "test-agent")
	headers.Set("Remote-User", "attacker")
	route, err := engine.Execute(context.Background(), cs, "a.example.com", headers, 100*time.Millisecond)
	if err != nil || route == nil {
		t.Fatalf("execute: %+v err=%v", route, err)
	}
	if route.Headers["X-Tenant"] != "acme" || route.Headers["X-Source"] != "dynroute" {
		t.Fatalf("unexpected emitted headers: %+v", route.Headers)
	}
}

func TestLuaCannotSetTrustedHeaders(t *testing.T) {
	for _, name := range identityHeaders {
		source := `zoraxy.setHeader("` + name + `", "attacker"); return { upstream = "192.168.100.1:80" }`
		engine := NewLuaEngine()
		cs, err := engine.Compile(source, "bad")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Execute(context.Background(), cs, "a.example.com", nil, 100*time.Millisecond); err == nil {
			t.Errorf("script was allowed to set %s", name)
		}
	}
}

func TestSyntaxCheck(t *testing.T) {
	engine := NewLuaEngine()
	if err := engine.Check("return { upstream = '1.2.3.4:80' }"); err != nil {
		t.Fatalf("valid script rejected: %v", err)
	}
	if err := engine.Check("if true then"); err == nil {
		t.Fatal("invalid script accepted")
	}
}

func TestVersionRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dynroute.json")
	engine, err := NewEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	err = engine.updateLocked(func(c *Config) error {
		rule := c.FindRule("default")
		rule.Versions = append(rule.Versions, &ScriptVersion{Version: 2, Source: "return nil", Note: "v2"})
		rule.ActiveVersion = 2
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := engine.Config().FindRule("default").ActiveVersion; got != 2 {
		t.Fatalf("active version = %d, want 2", got)
	}
	err = engine.updateLocked(func(c *Config) error {
		c.FindRule("default").ActiveVersion = 1
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := engine.Config().FindRule("default").ActiveVersion; got != 1 {
		t.Fatalf("rollback failed, active version = %d", got)
	}
	// Config must survive a reload.
	reloaded, err := NewEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Config().FindRule("default").ActiveVersion; got != 1 {
		t.Fatalf("reload lost active version: %d", got)
	}
}

func TestTinyAuthFailClosedAndIdentity(t *testing.T) {
	var capturedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		if r.URL.Path == "/api/auth/traefik" {
			if r.Header.Get("Cookie") == "deny=1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Remote-User", "alice")
			w.Header().Set("Remote-Groups", "admins")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.Auth.Endpoint = srv.URL + "/api/auth/traefik"
	provider := NewTinyAuthProvider(&cfg.Auth)

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/private?x=1", nil)
	req.Header.Set("Cookie", "session=ok")
	req.Header.Set("Remote-User", "attacker") // must be ignored
	res, err := provider.Authorize(context.Background(), req, "app.example.com", &ResolvedRoute{AuthRequired: true})
	if err != nil || !res.Allowed {
		t.Fatalf("expected allow, got %+v err=%v", res, err)
	}
	if res.Identity["Remote-User"] != "alice" || res.Identity["Remote-Groups"] != "admins" {
		t.Fatalf("unexpected identity: %+v", res.Identity)
	}
	if capturedHeaders.Get("X-Forwarded-Host") != "app.example.com" ||
		capturedHeaders.Get("X-Forwarded-Proto") != "http" ||
		capturedHeaders.Get("X-Forwarded-Uri") == "" {
		t.Fatalf("missing required forward auth headers: %+v", capturedHeaders)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	req2.Header.Set("Cookie", "deny=1")
	res2, err := provider.Authorize(context.Background(), req2, "app.example.com", &ResolvedRoute{AuthRequired: true})
	if err != nil || res2.Allowed || res2.Status != http.StatusUnauthorized {
		t.Fatalf("expected fail-closed 401, got %+v err=%v", res2, err)
	}
}

func TestStripClientIdentityHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	for _, h := range identityHeaders {
		req.Header.Set(h, "attacker")
	}
	StripClientIdentityHeaders(req)
	for _, h := range identityHeaders {
		if req.Header.Get(h) != "" {
			t.Errorf("header %s survived stripping", h)
		}
	}
}

// Host->route caching: distinct hosts must stay distinct, and a repeated host
// must return the same route from the cache.
func TestRouteCachePerHost(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Rules = []*Rule{ruleWithScript("r1", DefaultScript)}
	e := engineFromConfig(t, cfg)

	a, err := e.ResolveForEndpoint("r1", "192-168-100-2-8080.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.ResolveForEndpoint("r1", "192-168-100-3-9090.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Upstream != "192.168.100.2:8080" || b.Upstream != "192.168.100.3:9090" {
		t.Fatalf("wrong upstreams: %s, %s", a.Upstream, b.Upstream)
	}
	c, _ := e.ResolveForEndpoint("r1", "192-168-100-2-8080.example.com", nil)
	if c.Upstream != a.Upstream {
		t.Fatalf("cache hit drifted: %s != %s", c.Upstream, a.Upstream)
	}
}

// A Dynamic script (reads request headers) must not be cached: two requests
// with different headers must produce different routes.
func TestRouteCacheSkipsDynamic(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Rules = []*Rule{ruleWithScript("r1", `
local t = zoraxy.getHeader("X-Tenant")
return { upstream = "192.168.100.2:8080", scheme = "http", auth = true,
         headers = { ["X-Seen"] = t or "" } }`)}
	e := engineFromConfig(t, cfg)

	mk := func(tenant string) *EndpointTarget {
		r := httptest.NewRequest(http.MethodGet, "http://host.example.com/", nil)
		r.Header.Set("X-Tenant", tenant)
		tgt, err := e.ResolveForEndpoint("r1", "host.example.com", r)
		if err != nil {
			t.Fatal(err)
		}
		return tgt
	}
	one, two := mk("acme"), mk("globex")
	if one.Headers["X-Seen"] != "acme" || two.Headers["X-Seen"] != "globex" {
		t.Fatalf("dynamic result leaked across requests: %v / %v", one.Headers, two.Headers)
	}
}

// The cache stores the full ResolvedRoute, not just the upstream. Flag-driven
// Host/Origin/header settings must survive a cache hit and reach the upstream.
func TestFlagHeadersSurviveCache(t *testing.T) {
	var gotHost, gotOrigin, gotFlag string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotOrigin = r.Header.Get("Origin")
		gotFlag = r.Header.Get("X-Flag")
		w.WriteHeader(200)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Rules = []*Rule{ruleWithScript("r1", `
local up = "`+upAddr+`"
local route = { upstream = up, scheme = "http", auth = false }
if host:find("-h", 1, true) then
    route.proxyHost = up
    route.headers = { Origin = "http://" .. up, ["X-Flag"] = "h" }
elseif host:find("-l", 1, true) then
    route.proxyHost = "127.0.0.1:9999"
    route.headers = { Origin = "http://127.0.0.1:9999", ["X-Flag"] = "l" }
else
    route.preserveHost = true
end
return route`)}
	e := engineFromConfig(t, cfg)

	do := func(host string) {
		tgt, err := e.ResolveForEndpoint("r1", host, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		tgt.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "http://"+host+"/", nil))
	}

	// Cold, then warm (cache hit) for the same -h host.
	for i := 0; i < 2; i++ {
		gotHost, gotOrigin, gotFlag = "", "", ""
		do("8080-h.example.com")
		if gotHost != upAddr || gotOrigin != "http://"+upAddr || gotFlag != "h" {
			t.Fatalf("call %d: -h not applied: host=%q origin=%q flag=%q", i, gotHost, gotOrigin, gotFlag)
		}
	}
	// A different flag host must not reuse the -h route.
	gotHost, gotOrigin, gotFlag = "", "", ""
	do("8080-l.example.com")
	if gotHost != "127.0.0.1:9999" || gotFlag != "l" {
		t.Fatalf("-l not applied: host=%q flag=%q", gotHost, gotFlag)
	}
}
