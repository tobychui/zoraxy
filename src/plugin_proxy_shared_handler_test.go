package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"imuslab.com/zoraxy/mod/access"
	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

func TestPluginProxyMutationRoutesRequirePluginAuthorization(t *testing.T) {
	mux := http.NewServeMux()
	middleware := auth.NewPluginAuthMiddleware(auth.PluginMiddlewareOptions{
		TargetMux: mux,
		DeniedHandler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		},
	})
	RegisterHTTPProxyRestAPI(middleware)

	for _, path := range []string{
		"/plugin/api/proxy/add",
		"/plugin/api/proxy/setHostname",
		"/plugin/api/proxy/del",
	} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s returned %d without plugin key; want 401 (404 means unregistered)", path, response.Code)
		}
	}
}

func TestPluginProxyAddRejectsRootType(t *testing.T) {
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

	manager := auth.NewAPIKeyManager()
	key, err := manager.GenerateAPIKey("sync", []zoraxy_plugin.PermittedAPIEndpoint{{
		Method: http.MethodPost, Endpoint: "/plugin/api/proxy/add", Reason: "test",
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

	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/add",
		strings.NewReader(url.Values{
			"type": {"root"}, "ep": {"127.0.0.1:8080"},
			"defaultSiteOpt": {"1"}, "defaultSiteVal": {"127.0.0.1:8080"},
		}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", "Bearer "+key.APIKey)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)

	if strings.Contains(response.Body.String(), `"OK"`) {
		t.Fatal("Plugin API key created a root proxy rule")
	}
	if router.Root != nil {
		t.Fatal("Plugin API key changed the runtime root proxy rule")
	}
}

func TestPluginProxyAddDoesNotPublishWhenPersistenceFails(t *testing.T) {
	oldRouter, oldConfigDir, oldAccessController := dynamicProxyRouter, CONF_HTTP_PROXY, accessController
	t.Cleanup(func() {
		dynamicProxyRouter, CONF_HTTP_PROXY, accessController = oldRouter, oldConfigDir, oldAccessController
	})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = filepath.Join(t.TempDir(), "missing-directory")
	accessController = &access.Controller{
		DefaultAccessRule: &access.AccessRule{},
		ProxyAccessRule:   &sync.Map{},
	}

	manager := auth.NewAPIKeyManager()
	key, err := manager.GenerateAPIKey("sync", []zoraxy_plugin.PermittedAPIEndpoint{{
		Method: http.MethodPost, Endpoint: "/plugin/api/proxy/add", Reason: "test",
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
	request := httptest.NewRequest(http.MethodPost, "/plugin/api/proxy/add",
		strings.NewReader(url.Values{
			"type": {"host"}, "ep": {"127.0.0.1:8080"}, "rootname": {"new.example"},
		}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", "Bearer "+key.APIKey)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)

	if strings.Contains(response.Body.String(), `"OK"`) {
		t.Fatalf("create reported success despite persistence failure: %q", response.Body.String())
	}
	if _, err := router.LoadProxy("new.example"); err == nil {
		t.Fatal("endpoint was published to runtime despite persistence failure")
	}
}

func TestPluginDomainMutationRoutesCannotRenameOrDeleteRoot(t *testing.T) {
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
	root := dynamicproxy.GetDefaultProxyEndpoint()
	root.ProxyType = dynamicproxy.ProxyTypeRoot
	root.RootOrMatchingDomain = "/"
	router.Root = &root
	router.ProxyEndpoints.Store("/", &root)

	manager := auth.NewAPIKeyManager()
	key, err := manager.GenerateAPIKey("sync", []zoraxy_plugin.PermittedAPIEndpoint{
		{Method: http.MethodPost, Endpoint: "/plugin/api/proxy/setHostname", Reason: "test"},
		{Method: http.MethodPost, Endpoint: "/plugin/api/proxy/del", Reason: "test"},
	})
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

	call := func(path string, values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Authorization", "Bearer "+key.APIKey)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return response
	}
	rename := call("/plugin/api/proxy/setHostname", url.Values{
		"oldHostname": {"/"}, "newHostname": {"root-moved.example"},
	})
	if strings.Contains(rename.Body.String(), `"OK"`) {
		t.Fatal("Plugin API key renamed the root proxy rule")
	}
	remove := call("/plugin/api/proxy/del", url.Values{"ep": {"/"}})
	if strings.Contains(remove.Body.String(), `"OK"`) {
		t.Fatal("Plugin API key deleted the root proxy rule")
	}
	if router.Root == nil || router.Root.RootOrMatchingDomain != "/" {
		t.Fatal("Plugin API mutation changed the root runtime rule")
	}
}

func TestPersistAndAddProxyEndpointDoesNotPublishWhenPersistenceFails(t *testing.T) {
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

	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = "new.example"
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}

	if err := persistAndAddProxyEndpoint(&endpoint, prepared); err == nil {
		t.Fatal("expected persistence error")
	}
	if _, err := router.LoadProxy("new.example"); err == nil {
		t.Fatal("endpoint was published to runtime despite persistence failure")
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "new.example.config")); !os.IsNotExist(err) {
		t.Fatalf("unexpected config file state: %v", err)
	}
}

func TestReverseProxyHandleSetHostnameKeepsRuntimeWhenOldConfigIsMissing(t *testing.T) {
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
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/setHostname",
		strings.NewReader(url.Values{"oldHostname": {"old.example"}, "newHostname": {"new.example"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	ReverseProxyHandleSetHostname(response, request)

	if _, err := router.LoadProxy("old.example"); err != nil {
		t.Fatalf("old endpoint was removed after failed rename: %v", err)
	}
	if _, err := router.LoadProxy("new.example"); err == nil {
		t.Fatal("new endpoint was published despite missing old config")
	}
}

func TestReverseProxyHandleSetHostnamePreservesExistingEndpointSettings(t *testing.T) {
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

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/setHostname",
		strings.NewReader(url.Values{"oldHostname": {"old.example"}, "newHostname": {"new.example"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	ReverseProxyHandleSetHostname(response, request)

	if strings.TrimSpace(response.Body.String()) != `"OK"` {
		t.Fatalf("rename returned %q", response.Body.String())
	}
	renamed, err := router.LoadProxy("new.example")
	if err != nil {
		t.Fatalf("renamed endpoint missing from runtime: %v", err)
	}
	if strings.Join(renamed.MatchingDomainAlias, ",") != "alias.example" ||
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

func TestDeleteProxyEndpointKeepsRuntimeWhenConfigRemovalFails(t *testing.T) {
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
	endpoint.RootOrMatchingDomain = "delete.example"
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/del",
		strings.NewReader(url.Values{"ep": {"delete.example"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	DeleteProxyEndpoint(response, request)

	if _, err := router.LoadProxy("delete.example"); err != nil {
		t.Fatalf("endpoint was removed from runtime after config removal failed: %v", err)
	}
}
