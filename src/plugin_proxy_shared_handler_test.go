package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/rewrite"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

func TestPluginAliasAndHeaderMutationRoutesRequirePluginAuthorization(t *testing.T) {
	mux := http.NewServeMux()
	middleware := auth.NewPluginAuthMiddleware(auth.PluginMiddlewareOptions{
		TargetMux: mux,
		DeniedHandler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		},
	})
	RegisterHTTPProxyRestAPI(middleware)
	for _, path := range []string{
		"/plugin/api/proxy/setAlias",
		"/plugin/api/proxy/header/add",
		"/plugin/api/proxy/header/remove",
	} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s returned %d without plugin key; want 401 (404 means unregistered)", path, response.Code)
		}
	}
}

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
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = "shared.example"
	endpoint.MatchingDomainAlias = []string{"old.example"}
	endpoint.HeaderRewriteRules.UserDefinedHeaders = []*rewrite.UserDefinedHeader{
		{Key: "X-Old", Value: "old"},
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

	manager := auth.NewAPIKeyManager()
	key, err := manager.GenerateAPIKey("sync", []zoraxy_plugin.PermittedAPIEndpoint{
		{Method: http.MethodPost, Endpoint: "/plugin/api/proxy/setAlias", Reason: "test"},
		{Method: http.MethodPost, Endpoint: "/plugin/api/proxy/header/add", Reason: "test"},
		{Method: http.MethodPost, Endpoint: "/plugin/api/proxy/header/remove", Reason: "test"},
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
	aliasResponse := call("/plugin/api/proxy/setAlias", url.Values{
		"ep": {"shared.example"}, "alias": {`["new.example"]`},
	})
	if aliasResponse.Code != http.StatusOK || strings.TrimSpace(aliasResponse.Body.String()) != `"OK"` {
		t.Fatalf("alias handler returned %d %q", aliasResponse.Code, aliasResponse.Body.String())
	}
	addResponse := call("/plugin/api/proxy/header/add", url.Values{
		"type": {"add"}, "domain": {"shared.example"}, "direction": {"toOrigin"},
		"name": {"X-New"}, "value": {"value"},
	})
	if addResponse.Code != http.StatusOK || strings.TrimSpace(addResponse.Body.String()) != `"OK"` {
		t.Fatalf("header add handler returned %d %q", addResponse.Code, addResponse.Body.String())
	}
	removeResponse := call("/plugin/api/proxy/header/remove", url.Values{
		"domain": {"shared.example"}, "name": {"X-Old"},
	})
	if removeResponse.Code != http.StatusOK || strings.TrimSpace(removeResponse.Body.String()) != `"OK"` {
		t.Fatalf("header remove handler returned %d %q", removeResponse.Code, removeResponse.Body.String())
	}

	updated, err := router.LoadProxy("shared.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(updated.MatchingDomainAlias, ",") != "new.example" {
		t.Fatalf("aliases = %v, want [new.example]", updated.MatchingDomainAlias)
	}
	var foundNew bool
	for _, header := range updated.HeaderRewriteRules.UserDefinedHeaders {
		if header.Key == "X-New" && header.Value == "value" {
			foundNew = true
		}
		if header.Key == "X-Old" {
			t.Fatal("removed header remains")
		}
	}
	if !foundNew {
		t.Fatal("added header missing")
	}
}

func TestReverseProxyHandleAliasDoesNotMutateRuntimeWhenPersistenceFails(t *testing.T) {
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
	endpoint.RootOrMatchingDomain = "aliases.example"
	endpoint.MatchingDomainAlias = []string{"old.example"}
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/setAlias",
		strings.NewReader(url.Values{"ep": {"aliases.example"}, "alias": {`["new.example"]`}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	ReverseProxyHandleAlias(response, request)

	if strings.Contains(response.Body.String(), `"OK"`) {
		t.Fatal("alias update reported success despite persistence failure")
	}
	current, err := router.LoadProxy("aliases.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(current.MatchingDomainAlias, ",") != "old.example" {
		t.Fatalf("runtime aliases = %v after persistence failure; want old.example", current.MatchingDomainAlias)
	}
}

func TestReverseProxyHandleAliasRejectsCollisionWithExistingAlias(t *testing.T) {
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

	owner := dynamicproxy.GetDefaultProxyEndpoint()
	owner.ProxyType = dynamicproxy.ProxyTypeHost
	owner.RootOrMatchingDomain = "owner.example"
	owner.MatchingDomainAlias = []string{"taken.example"}
	ownerRoute, err := router.PrepareProxyRoute(&owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(ownerRoute); err != nil {
		t.Fatal(err)
	}
	target := dynamicproxy.GetDefaultProxyEndpoint()
	target.ProxyType = dynamicproxy.ProxyTypeHost
	target.RootOrMatchingDomain = "target.example"
	targetRoute, err := router.PrepareProxyRoute(&target)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(targetRoute); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/setAlias",
		strings.NewReader(url.Values{"ep": {"target.example"}, "alias": {`["TAKEN.EXAMPLE"]`}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	ReverseProxyHandleAlias(response, request)

	if strings.Contains(response.Body.String(), `"OK"`) {
		t.Fatal("alias update accepted a hostname already owned by another proxy")
	}
	current, err := router.LoadProxy("target.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(current.MatchingDomainAlias) != 0 {
		t.Fatalf("target aliases changed despite collision: %v", current.MatchingDomainAlias)
	}
}

func TestValidateProxyAliasesRejectsDuplicateAndOverlappingNames(t *testing.T) {
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	for _, aliases := range [][]string{
		{"same.example", "SAME.EXAMPLE"},
		{"*.example.com", "api.example.com"},
		{"*.sub.example.com", "*.example.com"},
	} {
		if err := validateProxyAliases(router, "target.example", aliases); err == nil {
			t.Errorf("validateProxyAliases(%v) accepted overlapping aliases", aliases)
		}
	}
}

func TestHandleCustomHeaderAddDoesNotMutateRuntimeWhenPersistenceFails(t *testing.T) {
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
	endpoint.RootOrMatchingDomain = "headers.example"
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/header/add",
		strings.NewReader(url.Values{
			"type": {"add"}, "domain": {"headers.example"}, "direction": {"toOrigin"},
			"name": {"X-Test"}, "value": {"value"},
		}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	HandleCustomHeaderAdd(response, request)

	current, err := router.LoadProxy("headers.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(current.HeaderRewriteRules.UserDefinedHeaders) != 0 {
		t.Fatalf("runtime headers changed despite persistence failure: %#v", current.HeaderRewriteRules.UserDefinedHeaders)
	}
}

func TestHandleCustomHeaderRemoveDoesNotMutateRuntimeWhenPersistenceFails(t *testing.T) {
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
	endpoint.RootOrMatchingDomain = "headers.example"
	endpoint.HeaderRewriteRules.UserDefinedHeaders = []*rewrite.UserDefinedHeader{
		{Key: "X-Test", Value: "value"},
	}
	prepared, err := router.PrepareProxyRoute(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.AddProxyRouteToRuntime(prepared); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/proxy/header/remove",
		strings.NewReader(url.Values{"domain": {"headers.example"}, "name": {"X-Test"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	HandleCustomHeaderRemove(response, request)

	current, err := router.LoadProxy("headers.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(current.HeaderRewriteRules.UserDefinedHeaders) != 1 ||
		current.HeaderRewriteRules.UserDefinedHeaders[0].Key != "X-Test" {
		t.Fatalf("runtime headers changed despite persistence failure: %#v", current.HeaderRewriteRules.UserDefinedHeaders)
	}
}
