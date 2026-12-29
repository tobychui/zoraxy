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

func TestPluginProxyHostMutations(t *testing.T) {
	oldRouter, oldConfigDir, oldAccessController := dynamicProxyRouter, CONF_HTTP_PROXY, accessController
	t.Cleanup(func() {
		dynamicProxyRouter, CONF_HTTP_PROXY, accessController = oldRouter, oldConfigDir, oldAccessController
	})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = t.TempDir()
	accessController = &access.Controller{
		DefaultAccessRule: &access.AccessRule{},
		ProxyAccessRule:   &sync.Map{},
	}

	const (
		add    = "/plugin/api/proxy/add"
		rename = "/plugin/api/proxy/setHostname"
		remove = "/plugin/api/proxy/del"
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
	for _, path := range []string{add, rename, remove} {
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

	formRequest := func(path string, form url.Values) *http.Request {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return request
	}
	call := func(path string, form url.Values) string {
		t.Helper()
		request := formRequest(path, form)
		request.Header.Set("Authorization", "Bearer "+key.APIKey)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return strings.TrimSpace(response.Body.String())
	}
	hostForm := func(hostname string) url.Values {
		return url.Values{"type": {"host"}, "rootname": {hostname}, "ep": {"127.0.0.1:8080"}}
	}

	if body := call(add, url.Values{"type": {"root"}, "ep": {"127.0.0.1:8080"}, "defaultSiteOpt": {"1"}}); !strings.Contains(body, "only create host proxy rules") {
		t.Fatalf("add default site returned %s", body)
	}
	if body := call(add, hostForm("host.example,alias.example")); body != `"OK"` {
		t.Fatalf("add host returned %s", body)
	}
	for _, hostname := range []string{"HOST.example", "alias.example", "other.example,alias.example", "root", "/"} {
		if body := call(add, hostForm(hostname)); !strings.Contains(body, `"error"`) {
			t.Errorf("add %q should be rejected, got %s", hostname, body)
		}
	}
	badUpstream := hostForm("unready.example")
	badUpstream.Set("ep", " ")
	if body := call(add, badUpstream); !strings.Contains(body, `"error"`) {
		t.Errorf("add with an unready upstream should be rejected, got %s", body)
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "unready.example.config")); !os.IsNotExist(err) {
		t.Errorf("unready host config should not be saved: %v", err)
	}

	adminResponse := httptest.NewRecorder()
	ReverseProxyHandleAddEndpoint(adminResponse, formRequest("/api/proxy/add", hostForm("admin.example,alias.example")))
	if body := strings.TrimSpace(adminResponse.Body.String()); !strings.Contains(body, "already used by another proxy rule") {
		t.Fatalf("Admin add should reject an alias in use, got %s", body)
	}

	if body := call(rename, url.Values{"oldHostname": {"host.example"}, "newHostname": {"alias.example"}}); !strings.Contains(body, `"error"`) {
		t.Errorf("rename to an existing alias should be rejected, got %s", body)
	}
	if body := call(rename, url.Values{"oldHostname": {"HOST.example"}, "newHostname": {"new.example"}}); body != `"OK"` {
		t.Fatalf("rename host returned %s", body)
	}
	renamed, err := router.LoadProxy("new.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(renamed.MatchingDomainAlias, ",") != "alias.example" || len(renamed.ActiveOrigins) != 1 {
		t.Fatal("rename lost the host's alias or upstream")
	}
	if _, err := router.LoadProxy("host.example"); err == nil {
		t.Error("old host remains in runtime")
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "new.example.config")); err != nil {
		t.Fatalf("renamed host config: %v", err)
	}
	if body := call(remove, url.Values{"ep": {"NEW.example"}}); body != `"OK"` {
		t.Fatalf("delete host returned %s", body)
	}
	if _, err := router.LoadProxy("new.example"); err == nil {
		t.Error("deleted host remains in runtime")
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "new.example.config")); !os.IsNotExist(err) {
		t.Errorf("deleted host config still exists or could not be checked: %v", err)
	}

	// A legacy host named "root" shares the default site's config filename.
	adminResponse = httptest.NewRecorder()
	ReverseProxyHandleAddEndpoint(adminResponse, formRequest("/api/proxy/add", hostForm("root")))
	if body := strings.TrimSpace(adminResponse.Body.String()); body != `"OK"` {
		t.Fatalf("creating the legacy Admin rule returned %s", body)
	}
	if body := call(rename, url.Values{"oldHostname": {"root"}, "newHostname": {"moved.example"}}); !strings.Contains(body, "reserved hostname") {
		t.Errorf("rename of the reserved config should be rejected, got %s", body)
	}
	if body := call(remove, url.Values{"ep": {"root"}}); !strings.Contains(body, "reserved hostname") {
		t.Errorf("delete of the reserved config should be rejected, got %s", body)
	}
	if _, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "root.config")); err != nil {
		t.Errorf("reserved config was changed: %v", err)
	}
}
