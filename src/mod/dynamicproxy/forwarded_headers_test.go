package dynamicproxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/websocketproxy"
)

// forwardRequest returns the headers the upstream receives for a request
func forwardRequest(t *testing.T, router *Router, r *http.Request) http.Header {
	t.Helper()
	var received http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)

	router.setForwardedHeaders(r)
	if isWebSocketRequest(r) {
		target.Scheme = "ws"
		websocketproxy.NewProxy(target, websocketproxy.Options{CopyAllHeaders: true}).ServeHTTP(httptest.NewRecorder(), r)
	} else {
		proxy := dpcore.NewDynamicProxyCore(target, "", &dpcore.DpcoreOptions{})
		if _, err := proxy.ServeHTTP(httptest.NewRecorder(), r, &dpcore.ResponseRewriteRuleSet{ProxyDomain: target.Host, OriginalHost: r.Host}); err != nil {
			t.Fatalf("proxy request failed: %v", err)
		}
	}
	if received == nil {
		t.Fatal("upstream received no request")
	}
	return received
}

var spoofedIPHeaders = map[string]string{
	"Forwarded":        "for=203.0.113.9",
	"X-Forwarded-For":  "203.0.113.9",
	"X-Real-Ip":        "203.0.113.9",
	"CF-Connecting-IP": "203.0.113.9",
	"Fastly-Client-IP": "203.0.113.9",
	"X-Forwarded-Host": "spoofed.example.com",
}

func TestForwardedHeadersFromUntrustedPeer(t *testing.T) {
	for _, trustProxyHeaders := range []bool{false, true} {
		for _, websocket := range []bool{false, true} {
			router := newTestRateLimitRouter(t, trustProxyHeaders, "104.16.0.0/13")
			r := newTestRequest("[2001:db8::1234]:44321", spoofedIPHeaders)
			r.Header["X_forwarded_for"] = []string{"203.0.113.9"}
			r.Header.Set("X-Unrelated", "keep")
			if websocket {
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
			}

			got := forwardRequest(t, router, r)
			for name, values := range got {
				if strings.Contains(strings.Join(values, ","), "203.0.113.9") {
					t.Errorf("websocket=%v: spoofed %s reached the upstream: %v", websocket, name, values)
				}
			}
			if xff := got.Get("X-Forwarded-For"); xff != "2001:db8::1234" {
				t.Errorf("websocket=%v: X-Forwarded-For = %q", websocket, xff)
			}
			if realIP := got.Get("X-Real-Ip"); !websocket && realIP != "2001:db8::1234" {
				t.Errorf("X-Real-Ip = %q", realIP)
			}
			if got.Get("X-Forwarded-Host") != "host.example.com" || got.Get("X-Unrelated") != "keep" {
				t.Errorf("websocket=%v: unexpected headers %v", websocket, got)
			}
		}
	}
}

// The trusted proxy list alone decides, also when the access rule ignores proxy headers
func TestForwardedHeadersFromTrustedProxy(t *testing.T) {
	for _, trustProxyHeaders := range []bool{false, true} {
		router := newTestRateLimitRouter(t, trustProxyHeaders, "104.16.0.0/13")
		got := forwardRequest(t, router, newTestRequest("104.16.5.1:443", map[string]string{
			"X-Forwarded-For":  "198.51.100.7",
			"CF-Connecting-IP": "198.51.100.7",
		}))
		for name, want := range map[string]string{
			"X-Forwarded-For":  "198.51.100.7, 104.16.5.1",
			"X-Real-Ip":        "198.51.100.7",
			"CF-Connecting-IP": "198.51.100.7",
		} {
			if value := got.Get(name); value != want {
				t.Errorf("%s = %q, want %q", name, value, want)
			}
		}
	}
}

func TestForwardedRealIPPriorityDependsOnPeer(t *testing.T) {
	router := newTestRateLimitRouter(t, false, "104.16.0.0/13", "10.0.0.1")
	for _, test := range []struct{ remoteAddr, cfConnectingIP, realIP string }{
		{"104.16.5.1:443", "198.51.100.7", "203.0.113.9"}, // Cloudflare, spoofed X-Real-Ip
		{"10.0.0.1:12345", "203.0.113.9", "198.51.100.7"}, // nginx, spoofed CF-Connecting-IP
	} {
		got := forwardRequest(t, router, newTestRequest(test.remoteAddr, map[string]string{
			"CF-Connecting-IP": test.cfConnectingIP,
			"X-Real-Ip":        test.realIP,
		}))
		if realIP := got.Get("X-Real-Ip"); realIP != "198.51.100.7" {
			t.Errorf("peer %s: X-Real-Ip = %q, want 198.51.100.7", test.remoteAddr, realIP)
		}
	}
}
