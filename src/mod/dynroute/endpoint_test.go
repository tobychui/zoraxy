package dynroute

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A dynamic endpoint (a Proxy Host with the dynamic-route option) resolves its
// upstream from the rule script, and the resulting handler forwards correctly.
func TestResolveForEndpoint(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	hostport := strings.TrimPrefix(upstream.URL, "http://")

	cfg := DefaultConfig()
	cfg.Rules = []*Rule{ruleWithScript("dynsite", `return { upstream = "`+hostport+`", scheme = "http", auth = false }`)}
	e := engineFromConfig(t, cfg)

	target, err := e.ResolveForEndpoint("dynsite", "app.example.com", nil)
	if err != nil || target == nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if target.Upstream != hostport {
		t.Fatalf("upstream = %q, want %q", target.Upstream, hostport)
	}
	if target.Handler == nil {
		t.Fatal("handler was not built")
	}
	target.Handler.ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "http://app.example.com/hello", nil))
	if gotPath != "/hello" {
		t.Fatalf("path = %q", gotPath)
	}
}

// A script that resolves outside the allowed subnets must be rejected.
func TestResolveForEndpointRejectsBadUpstream(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Rules = []*Rule{ruleWithScript("bad", `return { upstream = "8.8.8.8:80", scheme = "http" }`)}
	e := engineFromConfig(t, cfg)

	if target, err := e.ResolveForEndpoint("bad", "app.example.com", nil); err == nil || target != nil {
		t.Fatalf("expected rejection, got %+v err=%v", target, err)
	}
}

func TestResolveForEndpointUnknownRule(t *testing.T) {
	e := engineFromConfig(t, DefaultConfig())
	if _, err := e.ResolveForEndpoint("missing", "app.example.com", nil); err == nil {
		t.Fatal("expected an error for an unknown rule")
	}
}

func TestUpstreamHostOf(t *testing.T) {
	if got := UpstreamHostOf("192.168.1.2:8080"); got != "192.168.1.2" {
		t.Fatalf("got %q", got)
	}
	if got := UpstreamHostOf("192.168.1.2"); got != "192.168.1.2" {
		t.Fatalf("got %q", got)
	}
}
