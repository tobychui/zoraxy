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

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/info/logger"
)

/*
	A save through /api/proxy/edit must keep the rule's auth method unless the
	request names one.

	The handler read "authprovider" and treated an empty value as "0", so a
	request that did not carry the field (a script or another API client that
	sends only the settings it wants to change) wrote AuthMethodNone over a rule
	that used forward auth, basic auth or ZorxAuth.
*/

// newEditTestEnv gives a test its own rule folder and its own router (no listener
// is started), and puts the package globals the edit handler reads back the way
// they were when the test ends.
func newEditTestEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	oldConf, oldRouter, oldLB, oldLogger := CONF_HTTP_PROXY, dynamicProxyRouter, loadBalancer, SystemWideLogger
	t.Cleanup(func() {
		CONF_HTTP_PROXY, dynamicProxyRouter, loadBalancer, SystemWideLogger = oldConf, oldRouter, oldLB, oldLogger
	})

	l, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	SystemWideLogger = l
	loadBalancer = loadbalance.NewLoadBalancer(&loadbalance.Options{Logger: l})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{
		LoadBalancer: loadBalancer,
		Logger:       l,
	})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = dir
	return dir
}

// addEditTestRule saves a host rule for domain with the given auth method and adds it
// to the router, as the web UI does when a rule is created.
func addEditTestRule(t *testing.T, dir string, domain string, origin string, method dynamicproxy.AuthMethod) {
	t.Helper()
	ep := dynamicproxy.GetDefaultProxyEndpoint()
	ep.ProxyType = dynamicproxy.ProxyTypeHost
	ep.RootOrMatchingDomain = domain
	ep.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: origin, Weight: 1}}
	ep.AuthenticationProvider.AuthMethod = method

	js, err := json.MarshalIndent(&ep, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, domain+".config"), js, 0644); err != nil {
		t.Fatal(err)
	}
	ready, err := dynamicProxyRouter.PrepareProxyRoute(&ep)
	if err != nil {
		t.Fatal(err)
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(ready); err != nil {
		t.Fatal(err)
	}
}

func savedAuthMethod(t *testing.T, dir string, domain string) dynamicproxy.AuthMethod {
	t.Helper()
	js, err := os.ReadFile(filepath.Join(dir, domain+".config"))
	if err != nil {
		t.Fatal(err)
	}
	var ep dynamicproxy.ProxyEndpoint
	if err := json.Unmarshal(js, &ep); err != nil {
		t.Fatal(err)
	}
	return ep.AuthenticationProvider.AuthMethod
}

func postEdit(t *testing.T, form url.Values) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	ReverseProxyHandleEditEndpoint(rec, req)
	return strings.TrimSpace(rec.Body.String())
}

func TestEditEndpointKeepsStoredAuthMethod(t *testing.T) {
	cases := []struct {
		name     string
		stored   dynamicproxy.AuthMethod
		posted   *string // nil = the form has no authprovider field at all
		want     dynamicproxy.AuthMethod
		wantFail bool
	}{
		{"ForwardAuthNoField", dynamicproxy.AuthMethodForward, nil, dynamicproxy.AuthMethodForward, false},
		{"ForwardAuthEmptyField", dynamicproxy.AuthMethodForward, strPtr(""), dynamicproxy.AuthMethodForward, false},
		{"ZorxAuthNoField", dynamicproxy.AuthMethodZorxAuth, nil, dynamicproxy.AuthMethodZorxAuth, false},
		{"BasicNoField", dynamicproxy.AuthMethodBasic, nil, dynamicproxy.AuthMethodBasic, false},
		{"NoneNoField", dynamicproxy.AuthMethodNone, nil, dynamicproxy.AuthMethodNone, false},
		{"ChangeToNone", dynamicproxy.AuthMethodForward, strPtr("0"), dynamicproxy.AuthMethodNone, false},
		{"ChangeToForward", dynamicproxy.AuthMethodNone, strPtr("2"), dynamicproxy.AuthMethodForward, false},
		{"ChangeToZorxAuth", dynamicproxy.AuthMethodForward, strPtr("4"), dynamicproxy.AuthMethodZorxAuth, false},
		{"SameValue", dynamicproxy.AuthMethodForward, strPtr("2"), dynamicproxy.AuthMethodForward, false},
		{"NotANumberIsRefused", dynamicproxy.AuthMethodForward, strPtr("abc"), dynamicproxy.AuthMethodForward, true},
		{"OutOfRangeIsRefused", dynamicproxy.AuthMethodForward, strPtr("9"), dynamicproxy.AuthMethodForward, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := newEditTestEnv(t)
			addEditTestRule(t, dir, "app.example.net", "127.0.0.1:19001", c.stored)

			// An unrelated setting changes in the same request.
			form := url.Values{"rootname": {"app.example.net"}, "rate": {"true"}, "ratenum": {"100"}}
			if c.posted != nil {
				form.Set("authprovider", *c.posted)
			}
			body := postEdit(t, form)
			failed := strings.Contains(body, "error")
			if failed != c.wantFail {
				t.Fatalf("response %q: failed=%v, want failed=%v", body, failed, c.wantFail)
			}

			ep, err := dynamicProxyRouter.LoadProxy("app.example.net")
			if err != nil {
				t.Fatalf("rule is not in the running router: %v", err)
			}
			if got := ep.AuthenticationProvider.AuthMethod; got != c.want {
				t.Fatalf("running rule: auth method %d, want %d", got, c.want)
			}
			if !c.wantFail {
				if got := savedAuthMethod(t, dir, "app.example.net"); got != c.want {
					t.Fatalf("saved file: auth method %d, want %d", got, c.want)
				}
				if !ep.RequireRateLimit || ep.RateLimit != 100 {
					t.Fatalf("the unrelated setting was not saved: rate limit %v/%d", ep.RequireRateLimit, ep.RateLimit)
				}
			}
		})
	}
}

func strPtr(s string) *string { return &s }
