package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
)

func TestPluginDomainRouteRequiresPluginAuthorization(t *testing.T) {
	mux := http.NewServeMux()
	middleware := auth.NewPluginAuthMiddleware(auth.PluginMiddlewareOptions{
		TargetMux: mux,
		DeniedHandler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		},
	})
	RegisterHTTPProxyRestAPI(middleware)

	for _, path := range []string{
		"/plugin/api/proxy/domain/create",
		"/plugin/api/proxy/domain/rename",
		"/plugin/api/proxy/domain/delete",
	} {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s returned %d without a plugin key, want 401 (404 means unregistered)", path, response.Code)
		}
	}
}

func TestProxyHostnameConflictIncludesAliases(t *testing.T) {
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	owner := dynamicproxy.GetDefaultProxyEndpoint()
	owner.ProxyType = dynamicproxy.ProxyTypeHost
	owner.RootOrMatchingDomain = "existing.example"
	owner.MatchingDomainAlias = []string{"alias.example"}
	if err := router.AddProxyRouteToRuntime(&owner); err != nil {
		t.Fatal(err)
	}
	if !proxyHostnameConflict(router, "ALIAS.EXAMPLE") {
		t.Fatal("expected hostname collision with existing alias")
	}
}

func TestPluginProxyDomainCreatePersistsAndAddsHostWithoutUpstream(t *testing.T) {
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

	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/domain/create",
		strings.NewReader(url.Values{"hostname": {"new.example"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	pluginProxyDomainCreate(response, request)

	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"OK"` {
		t.Fatalf("create returned %d %q, want 200 JSON string", response.Code, response.Body.String())
	}
	endpoint, err := router.LoadProxy("new.example")
	if err != nil {
		t.Fatalf("created endpoint not present in runtime: %v", err)
	}
	if endpoint.ProxyType != dynamicproxy.ProxyTypeHost || len(endpoint.ActiveOrigins) != 0 {
		t.Fatalf("created endpoint = type %v, upstreams %d; want host with no upstream", endpoint.ProxyType, len(endpoint.ActiveOrigins))
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "new.example.config")); err != nil {
		t.Fatalf("created config not persisted: %v", err)
	}
}

func TestPluginProxyDomainCreateDoesNotPublishWhenPersistenceFails(t *testing.T) {
	oldRouter, oldConfigDir := dynamicProxyRouter, CONF_HTTP_PROXY
	t.Cleanup(func() {
		dynamicProxyRouter, CONF_HTTP_PROXY = oldRouter, oldConfigDir
	})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = filepath.Join(t.TempDir(), "missing-directory")

	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/domain/create",
		strings.NewReader(url.Values{"hostname": {"new.example"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	pluginProxyDomainCreate(response, request)

	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"OK"`) {
		t.Fatalf("create unexpectedly reported success: %d %q", response.Code, response.Body.String())
	}
	if _, err := router.LoadProxy("new.example"); err == nil {
		t.Fatal("endpoint was published to runtime despite persistence failure")
	}
}

func TestPluginProxyDomainRenamePreservesUnchangedFields(t *testing.T) {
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
	endpoint.RootOrMatchingDomain = "old.example"
	endpoint.MatchingDomainAlias = []string{"alias.example"}
	endpoint.Tags = []string{"keep"}
	endpoint.BypassGlobalTLS = true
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

	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/domain/rename",
		strings.NewReader(url.Values{"old_hostname": {"old.example"}, "new_hostname": {"new.example"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	pluginProxyDomainRename(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"OK"` {
		t.Fatalf("rename returned %d %q", response.Code, response.Body.String())
	}

	renamed, err := router.LoadProxy("new.example")
	if err != nil {
		t.Fatalf("renamed endpoint missing from runtime: %v", err)
	}
	if renamed.RootOrMatchingDomain != "new.example" ||
		strings.Join(renamed.MatchingDomainAlias, ",") != "alias.example" ||
		strings.Join(renamed.Tags, ",") != "keep" || !renamed.BypassGlobalTLS {
		t.Fatalf("rename discarded unrelated settings: %#v", renamed)
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "new.example.config")); err != nil {
		t.Fatalf("renamed config missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "old.example.config")); !os.IsNotExist(err) {
		t.Fatalf("old config still exists or could not be checked: %v", err)
	}
}
