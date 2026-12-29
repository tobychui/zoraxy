package dynamicproxy

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"imuslab.com/zoraxy/mod/access"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
)

func newTestRouterWithEndpoint(hostname string, enableNTLM bool) *Router {
	r := &Router{ProxyEndpoints: &sync.Map{}, Option: &RouterOption{}}
	r.ProxyEndpoints.Store(hostname, &ProxyEndpoint{
		RootOrMatchingDomain: hostname,
		EnableNTLM:           enableNTLM,
	})
	return r
}

// Browsers do not run NTLM over HTTP/2, so a host with EnableNTLM must not
// offer "h2", whatever the rest of the listener advertises.
func TestGetConfigForClientDisablesHTTP2ForNTLMHost(t *testing.T) {
	router := newTestRouterWithEndpoint("mail.example.com", true)
	base := &tls.Config{NextProtos: []string{"h2", "http/1.1"}}

	cfg, err := router.getConfigForClient(base, nil)(&tls.ClientHelloInfo{ServerName: "mail.example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected an override config for the NTLM host, got nil")
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Errorf("NextProtos = %v, want [http/1.1]", cfg.NextProtos)
	}
	if len(base.NextProtos) != 2 {
		t.Errorf("base config was modified: NextProtos = %v", base.NextProtos)
	}
}

// Returning nil makes crypto/tls use the listener's config, so every other
// host keeps HTTP/2.
func TestGetConfigForClientLeavesOtherHostsUnchanged(t *testing.T) {
	router := newTestRouterWithEndpoint("app.example.com", false)
	base := &tls.Config{NextProtos: []string{"h2", "http/1.1"}}

	for _, sn := range []string{"app.example.com", "unregistered.example.com", ""} {
		cfg, err := router.getConfigForClient(base, nil)(&tls.ClientHelloInfo{ServerName: sn})
		if err != nil {
			t.Fatalf("unexpected error for ServerName %q: %v", sn, err)
		}
		if cfg != nil {
			t.Errorf("ServerName %q: expected nil (no override), got %+v", sn, cfg)
		}
	}
}

// The callback wraps the mTLS one. A host without EnableNTLM must get exactly
// what the wrapped callback returns.
func TestGetConfigForClientPassesWrappedCallbackThrough(t *testing.T) {
	router := newTestRouterWithEndpoint("app.example.com", false)
	base := &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	wrapped := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	next := func(*tls.ClientHelloInfo) (*tls.Config, error) { return wrapped, nil }

	for _, sn := range []string{"app.example.com", "unregistered.example.com", ""} {
		cfg, err := router.getConfigForClient(base, next)(&tls.ClientHelloInfo{ServerName: sn})
		if err != nil {
			t.Fatalf("unexpected error for ServerName %q: %v", sn, err)
		}
		if cfg != wrapped {
			t.Errorf("ServerName %q: got %p, want the config of the wrapped callback", sn, cfg)
		}
	}
}

// A host with both mTLS and EnableNTLM keeps its client certificate policy and
// is served over HTTP/1.1 only.
func TestGetConfigForClientKeepsWrappedConfigForNTLMHost(t *testing.T) {
	router := newTestRouterWithEndpoint("mail.example.com", true)
	base := &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	wrapped := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{"h2", "http/1.1"}}
	next := func(*tls.ClientHelloInfo) (*tls.Config, error) { return wrapped, nil }
	getConfig := router.getConfigForClient(base, next)

	cfg, err := getConfig(&tls.ClientHelloInfo{ServerName: "mail.example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("client certificate policy of the wrapped callback was lost: %+v", cfg)
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Errorf("NextProtos = %v, want [http/1.1]", cfg.NextProtos)
	}
	if len(wrapped.NextProtos) != 2 {
		t.Errorf("config of the wrapped callback was modified: NextProtos = %v", wrapped.NextProtos)
	}

	again, _ := getConfig(&tls.ClientHelloInfo{ServerName: "mail.example.com"})
	if again != cfg {
		t.Error("expected the same config on the next handshake, session tickets would not survive")
	}
}

// HTTP/3 must not be advertised for a host with EnableNTLM.
func TestGetAltSvcValueForSkipsNTLMHost(t *testing.T) {
	router := newTestRouterWithEndpoint("mail.example.com", true)
	if got := router.getAltSvcValueFor(&ProxyEndpoint{EnableNTLM: true}); got != "" {
		t.Errorf("Alt-Svc for NTLM host = %q, want empty", got)
	}
	if got, want := router.getAltSvcValueFor(&ProxyEndpoint{}), router.getAltSvcValue(); got != want {
		t.Errorf("Alt-Svc for other host = %q, want %q", got, want)
	}
}

// newNonTLSTestFrontend serves handleNonTLSRequest for one endpoint in front
// of an upstream that answers with the number of the upstream connection the
// request arrived on.
func newNonTLSTestFrontend(t *testing.T, enableNTLM bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	connIDs := map[string]int{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if _, ok := connIDs[r.RemoteAddr]; !ok {
			connIDs[r.RemoteAddr] = len(connIDs) + 1
		}
		id := connIDs[r.RemoteAddr]
		mu.Unlock()
		_, _ = io.WriteString(w, strconv.Itoa(id))
	}))
	t.Cleanup(upstream.Close)

	origin := &loadbalance.Upstream{OriginIpOrDomain: strings.TrimPrefix(upstream.URL, "http://")}
	if err := origin.StartProxy(""); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	router := &Router{
		ProxyEndpoints: &sync.Map{},
		Option:         &RouterOption{AccessController: &access.Controller{DefaultAccessRule: &access.AccessRule{}}},
		loadBalancer:   &loadbalance.RouteManager{},
	}
	router.mux = &ProxyHandler{Parent: router}
	sep := &ProxyEndpoint{
		RootOrMatchingDomain:   "mail.example.com",
		ActiveOrigins:          []*loadbalance.Upstream{origin},
		AuthenticationProvider: &AuthenticationProvider{},
		EnableNTLM:             enableNTLM,
		parent:                 router,
	}

	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router.handleNonTLSRequest(w, r, sep)
	}))
	router.trackConnPins(front.Config)
	front.Start()
	t.Cleanup(front.Close)
	return front
}

// getOverOwnConnection sends requests over one keep-alive connection of its own
func getOverOwnConnection(t *testing.T, url string) func() string {
	t.Helper()
	tr := &http.Transport{MaxConnsPerHost: 1}
	t.Cleanup(tr.CloseIdleConnections)
	return func() string {
		t.Helper()
		res, err := (&http.Client{Transport: tr}).Get(url)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		return string(body)
	}
}

// Plain HTTP requests (port 80 of a host with BypassGlobalTLS, secondary
// listeners) are served by handleNonTLSRequest instead of the host handler.
// A host with EnableNTLM must be pinned there as well.
func TestNonTLSRequestPinsUpstreamConnection(t *testing.T) {
	front := newNonTLSTestFrontend(t, true)
	alice, bob := getOverOwnConnection(t, front.URL), getOverOwnConnection(t, front.URL)

	if got := alice(); got != "1" {
		t.Fatalf("alice used upstream connection %s, want 1", got)
	}
	if got := bob(); got != "2" {
		t.Fatalf("bob used upstream connection %s, want his own (2)", got)
	}
	if got := alice(); got != "1" {
		t.Fatalf("alice used upstream connection %s, want 1 again", got)
	}
}

// Without the option the plain HTTP handler keeps using the shared pool.
func TestNonTLSRequestSharesPoolWithoutOption(t *testing.T) {
	front := newNonTLSTestFrontend(t, false)

	if got := getOverOwnConnection(t, front.URL)(); got != "1" {
		t.Fatalf("first client used upstream connection %s, want 1", got)
	}
	if got := getOverOwnConnection(t, front.URL)(); got != "1" {
		t.Fatalf("second client used upstream connection %s, want the pooled one (1)", got)
	}
}
