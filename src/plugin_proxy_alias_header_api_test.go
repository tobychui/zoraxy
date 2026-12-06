package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/rewrite"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

func TestPluginAliasAndHeaderRoutesRequirePluginAuthorization(t *testing.T) {
	mux := http.NewServeMux()
	middleware := auth.NewPluginAuthMiddleware(auth.PluginMiddlewareOptions{
		TargetMux: mux,
		DeniedHandler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		},
	})
	RegisterHTTPProxyRestAPI(middleware)
	for _, path := range []string{
		"/plugin/api/proxy/domain/aliases",
		"/plugin/api/proxy/header/upsert",
		"/plugin/api/proxy/header/remove",
	} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s returned %d without plugin key; want 401", path, response.Code)
		}
	}
}

func TestValidateProxyAliasesRejectsDuplicateAliases(t *testing.T) {
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}

	err = validateProxyAliases(router, "new.example", []string{"alias.example", "ALIAS.EXAMPLE"})
	if err == nil {
		t.Fatal("expected duplicate aliases to be rejected case-insensitively")
	}
}

func TestPluginProxyDomainAliasesReplaceOrderedListAndPersist(t *testing.T) {
	oldRouter, oldConfigDir := dynamicProxyRouter, CONF_HTTP_PROXY
	t.Cleanup(func() {
		dynamicProxyRouter, CONF_HTTP_PROXY = oldRouter, oldConfigDir
	})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = t.TempDir()
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = "aliases.example"
	endpoint.MatchingDomainAlias = []string{"old.example"}
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}
	if err := SaveReverseProxyConfig(&endpoint); err != nil {
		t.Fatal(err)
	}

	manager := auth.NewAPIKeyManager()
	key, err := manager.GenerateAPIKey("sync", []zoraxy_plugin.PermittedAPIEndpoint{{
		Method: http.MethodPost, Endpoint: "/plugin/api/proxy/domain/aliases", Reason: "test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	middleware := auth.NewPluginAuthMiddleware(auth.PluginMiddlewareOptions{
		TargetMux: mux, ApiKeyManager: manager,
		DeniedHandler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		},
	})
	RegisterHTTPProxyRestAPI(middleware)
	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/domain/aliases",
		strings.NewReader(url.Values{"hostname": {"aliases.example"}, "aliases": {`["second.example","first.example"]`}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", "Bearer "+key.APIKey)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"OK"` {
		t.Fatalf("alias replacement returned %d %q", response.Code, response.Body.String())
	}
	if request.Header.Get("Cookie") != "" || request.Header.Get("Origin") != "" || request.Header.Get("Referer") != "" {
		t.Fatal("test request unexpectedly included browser authorization headers")
	}

	runtimeEndpoint, err := router.LoadProxy("aliases.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(runtimeEndpoint.MatchingDomainAlias, ",") != "second.example,first.example" {
		t.Fatalf("runtime aliases = %v, want ordered replacement", runtimeEndpoint.MatchingDomainAlias)
	}
	data, err := os.ReadFile(filepath.Join(CONF_HTTP_PROXY, "aliases.example.config"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted dynamicproxy.ProxyEndpoint
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if strings.Join(persisted.MatchingDomainAlias, ",") != "second.example,first.example" {
		t.Fatalf("persisted aliases = %v, want ordered replacement", persisted.MatchingDomainAlias)
	}
}

func TestPluginProxyHeaderUpsertReplacesKeyIgnoringCase(t *testing.T) {
	oldRouter, oldConfigDir := dynamicProxyRouter, CONF_HTTP_PROXY
	t.Cleanup(func() {
		dynamicProxyRouter, CONF_HTTP_PROXY = oldRouter, oldConfigDir
	})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = t.TempDir()
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = "headers.example"
	endpoint.HeaderRewriteRules.UserDefinedHeaders = []*rewrite.UserDefinedHeader{
		{Key: "x-test", Value: "old-one"},
		{Key: "X-TEST", Value: "old-two"},
	}
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}
	if err := SaveReverseProxyConfig(&endpoint); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/header/upsert",
		strings.NewReader(url.Values{
			"hostname": {"headers.example"}, "direction": {"toOrigin"},
			"name": {"x-test"}, "value": {"new"}, "kind": {"add"},
		}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	pluginProxyHeaderUpsert(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"OK"` {
		t.Fatalf("header upsert returned %d %q", response.Code, response.Body.String())
	}

	updated, err := router.LoadProxy("headers.example")
	if err != nil {
		t.Fatal(err)
	}
	var matched int
	for _, header := range updated.HeaderRewriteRules.UserDefinedHeaders {
		if strings.EqualFold(header.Key, "X-Test") {
			matched++
			if header.Value != "new" || header.IsRemove {
				t.Fatalf("unexpected replacement rule: %#v", header)
			}
		}
	}
	if matched != 1 {
		t.Fatalf("found %d case-insensitive matches; want exactly one", matched)
	}
}

func TestPluginProxyHeaderRemoveRemovesAllCaseInsensitiveMatches(t *testing.T) {
	oldRouter, oldConfigDir := dynamicProxyRouter, CONF_HTTP_PROXY
	t.Cleanup(func() {
		dynamicProxyRouter, CONF_HTTP_PROXY = oldRouter, oldConfigDir
	})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = t.TempDir()
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = "headers.example"
	endpoint.HeaderRewriteRules.UserDefinedHeaders = []*rewrite.UserDefinedHeader{
		{Key: "x-test", Value: "one"},
		{Key: "X-TEST", Value: "two"},
	}
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}
	if err := SaveReverseProxyConfig(&endpoint); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/header/remove",
		strings.NewReader(url.Values{"hostname": {"headers.example"}, "name": {"x-test"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	pluginProxyHeaderRemove(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"OK"` {
		t.Fatalf("header removal returned %d %q", response.Code, response.Body.String())
	}

	updated, err := router.LoadProxy("headers.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range updated.HeaderRewriteRules.UserDefinedHeaders {
		if strings.EqualFold(header.Key, "x-test") {
			t.Fatalf("case-insensitive matching header remains: %#v", header)
		}
	}
}
