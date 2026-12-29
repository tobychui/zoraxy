package dynamicproxy

import (
	"crypto/tls"
	"sync"
	"testing"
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
