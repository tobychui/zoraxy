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
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

func TestPluginAliasAndHeaderRoutesUseAdminHandlerContracts(t *testing.T) {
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
	const hostname = "shared.example"
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = hostname
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}

	const (
		setAlias     = "/plugin/api/proxy/setAlias"
		addHeader    = "/plugin/api/proxy/header/add"
		removeHeader = "/plugin/api/proxy/header/remove"
	)
	mux := http.NewServeMux()
	manager := auth.NewAPIKeyManager()
	middleware := auth.NewPluginAuthMiddleware(auth.PluginMiddlewareOptions{
		TargetMux: mux, ApiKeyManager: manager,
		DeniedHandler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		},
	})
	RegisterHTTPProxyRestAPI(middleware)
	var permissions []zoraxy_plugin.PermittedAPIEndpoint
	for _, path := range []string{setAlias, addHeader, removeHeader} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s without key: got %d, want 401", path, response.Code)
		}
		permissions = append(permissions, zoraxy_plugin.PermittedAPIEndpoint{
			Method: http.MethodPost, Endpoint: path, Reason: "test",
		})
	}
	key, err := manager.GenerateAPIKey("sync", permissions)
	if err != nil {
		t.Fatal(err)
	}

	call := func(path string, form url.Values) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Authorization", "Bearer "+key.APIKey)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `"OK"` {
			t.Fatalf("%s returned %d %q", path, response.Code, response.Body.String())
		}
	}

	call(setAlias, url.Values{"ep": {hostname}, "alias": {`["*.example","new.example"]`}})
	call(addHeader, url.Values{"type": {"add"}, "domain": {hostname}, "direction": {"toOrigin"}, "name": {"X-Sync"}, "value": {"old"}})
	call(addHeader, url.Values{"type": {"add"}, "domain": {hostname}, "direction": {"toOrigin"}, "name": {"x-sync"}, "value": {"new"}})

	updated, err := router.LoadProxy(hostname)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(updated.MatchingDomainAlias, ",") != "*.example,new.example" {
		t.Fatalf("unexpected aliases: %v", updated.MatchingDomainAlias)
	}
	headers := updated.HeaderRewriteRules.UserDefinedHeaders
	if len(headers) != 1 || headers[0].Value != "new" {
		t.Fatalf("expected one replacement header, got %v", headers)
	}

	call(removeHeader, url.Values{"domain": {hostname}, "name": {"X-SYNC"}})
	if updated.UserDefinedHeaderExists("X-Sync") {
		t.Error("removed header remains in runtime")
	}

	config, err := os.ReadFile(filepath.Join(CONF_HTTP_PROXY, hostname+".config"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted dynamicproxy.ProxyEndpoint
	if err := json.Unmarshal(config, &persisted); err != nil {
		t.Fatal(err)
	}
	if strings.Join(persisted.MatchingDomainAlias, ",") != "*.example,new.example" || persisted.UserDefinedHeaderExists("X-Sync") {
		t.Fatal("persisted config does not match the alias and header updates")
	}
}
