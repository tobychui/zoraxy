package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/tlscert"
)

/*
	Reload of the proxy rules from disk.

	The rule files of a deployment change under a running Zoraxy. The reload must
	bring the running router to what the files say, leave an unchanged rule alone,
	and never remove rules because a file could not be read.
*/

// newProxyTestEnv gives a test its own rule folder and its own router (no listener
// is started), and puts the package globals the reload reads back the way they were
// when the test ends.
func newProxyTestEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	oldConf, oldRouter, oldLB, oldLogger, oldLoaded := CONF_HTTP_PROXY, dynamicProxyRouter, loadBalancer, SystemWideLogger, proxyRulesLoaded.Load()
	t.Cleanup(func() {
		CONF_HTTP_PROXY, dynamicProxyRouter, loadBalancer, SystemWideLogger = oldConf, oldRouter, oldLB, oldLogger
		proxyRulesLoaded.Store(oldLoaded)
	})
	proxyRulesLoaded.Store(true)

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

// testRule builds a host rule for domain that proxies to origin with the given auth method.
func testRule(domain string, origin string, method dynamicproxy.AuthMethod) *dynamicproxy.ProxyEndpoint {
	ep := dynamicproxy.GetDefaultProxyEndpoint()
	ep.ProxyType = dynamicproxy.ProxyTypeHost
	ep.RootOrMatchingDomain = domain
	ep.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: origin, Weight: 1}}
	ep.AuthenticationProvider.AuthMethod = method
	return &ep
}

// writeRuleFile writes the rule the way SaveReverseProxyConfig does, without touching the router.
func writeRuleFile(t *testing.T, dir string, ep *dynamicproxy.ProxyEndpoint) {
	t.Helper()
	js, err := json.MarshalIndent(ep, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	name := ep.RootOrMatchingDomain + ".config"
	if ep.ProxyType == dynamicproxy.ProxyTypeRoot {
		name = "root.config"
	}
	if err := os.WriteFile(filepath.Join(dir, name), js, 0644); err != nil {
		t.Fatal(err)
	}
}

func runtimeAuthMethod(t *testing.T, domain string) dynamicproxy.AuthMethod {
	t.Helper()
	ep, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		t.Fatalf("rule %s is not in the running router: %v", domain, err)
	}
	return ep.AuthenticationProvider.AuthMethod
}

// startWithFiles writes the rules to the folder and loads them the way start up does.
func startWithFiles(t *testing.T, dir string, rules ...*dynamicproxy.ProxyEndpoint) {
	t.Helper()
	for _, r := range rules {
		writeRuleFile(t, dir, r)
		name := r.RootOrMatchingDomain + ".config"
		if r.ProxyType == dynamicproxy.ProxyTypeRoot {
			name = "root.config"
		}
		if err := LoadReverseProxyConfig(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func runningDomains() []string {
	out := []string{}
	for k := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestReloadAppliesChangedRemovedAndNewRuleFiles(t *testing.T) {
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir,
		testRule("keep.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone),
		testRule("gate.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone),
		testRule("gone.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone),
	)
	keepBefore, _ := dynamicProxyRouter.LoadProxy("keep.example.net")

	// What a deployment does to the folder: one rule gets a gate, one file leaves, one arrives.
	gate := testRule("gate.example.net", "127.0.0.1:19002", dynamicproxy.AuthMethodForward)
	writeRuleFile(t, dir, gate)
	if err := os.Remove(filepath.Join(dir, "gone.example.net.config")); err != nil {
		t.Fatal(err)
	}
	writeRuleFile(t, dir, testRule("new.example.net", "127.0.0.1:19003", dynamicproxy.AuthMethodZorxAuth))

	report, err := ReloadProxyRulesFromDisk()
	if err != nil {
		t.Fatalf("reload: %v (report %+v)", err, report)
	}
	if got := strings.Join(report.Changed, ","); got != "gate.example.net" {
		t.Errorf("changed = %q, want gate.example.net", got)
	}
	if got := strings.Join(report.Loaded, ","); got != "new.example.net" {
		t.Errorf("loaded = %q, want new.example.net", got)
	}
	if got := strings.Join(report.Removed, ","); got != "gone.example.net" {
		t.Errorf("removed = %q, want gone.example.net", got)
	}
	if report.Unchanged != 1 {
		t.Errorf("unchanged = %d, want 1", report.Unchanged)
	}

	if got := strings.Join(runningDomains(), ","); got != "gate.example.net,keep.example.net,new.example.net" {
		t.Errorf("running rules = %q", got)
	}
	if got := runtimeAuthMethod(t, "gate.example.net"); got != dynamicproxy.AuthMethodForward {
		t.Errorf("gate.example.net auth method %d, want forward (2)", got)
	}
	ep, _ := dynamicProxyRouter.LoadProxy("gate.example.net")
	if ep.ActiveOrigins[0].OriginIpOrDomain != "127.0.0.1:19002" {
		t.Errorf("gate.example.net origin %q, want 127.0.0.1:19002", ep.ActiveOrigins[0].OriginIpOrDomain)
	}
	if got := runtimeAuthMethod(t, "new.example.net"); got != dynamicproxy.AuthMethodZorxAuth {
		t.Errorf("new.example.net auth method %d, want ZorxAuth (4)", got)
	}
	keepAfter, _ := dynamicProxyRouter.LoadProxy("keep.example.net")
	if keepAfter != keepBefore {
		t.Errorf("keep.example.net was replaced although its file did not change")
	}
}

// Rules the way start up loaded them must read as unchanged: a reload that finds
// "changes" in every rule would replace the whole router on every deploy.
func TestReloadWithNothingChangedTouchesNothing(t *testing.T) {
	dir := newProxyTestEnv(t)
	a := testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward)
	a.MatchingDomainAlias = []string{"a2.example.net"}
	a.RequireRateLimit, a.RateLimit = true, 60
	startWithFiles(t, dir, a, testRule("b.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone))
	before := map[string]*dynamicproxy.ProxyEndpoint{}
	for k, v := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
		before[k] = v
	}

	report, err := ReloadProxyRulesFromDisk()
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Loaded)+len(report.Changed)+len(report.Removed) != 0 || report.RootChanged || report.Unchanged != 2 {
		t.Fatalf("expected a no-op over 2 rules, got %s", report.Summary())
	}
	for k, v := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
		if before[k] != v {
			t.Errorf("rule %s was replaced by a reload with nothing changed", k)
		}
	}
}

// A rule saved by the web UI (SaveReverseProxyConfig) must also read as unchanged.
func TestReloadAfterUISaveIsANoOp(t *testing.T) {
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir, testRule("ui.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward))
	form := url.Values{"rootname": {"ui.example.net"}, "authprovider": {"2"}, "rate": {"true"}, "ratenum": {"25"}}
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	ReverseProxyHandleEditEndpoint(rec, req)
	if strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("edit failed: %s", rec.Body.String())
	}
	report, err := ReloadProxyRulesFromDisk()
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Changed)+len(report.Loaded)+len(report.Removed) != 0 || report.Unchanged != 1 {
		t.Fatalf("a rule just saved by the UI should read as unchanged: %s", report.Summary())
	}
	if got := runtimeAuthMethod(t, "ui.example.net"); got != dynamicproxy.AuthMethodForward {
		t.Fatalf("auth method %d after the UI save and the reload, want forward (2)", got)
	}
}

func TestReloadAppliesRootConfig(t *testing.T) {
	dir := newProxyTestEnv(t)
	root := testRule("/", "127.0.0.1:19001", dynamicproxy.AuthMethodNone)
	root.ProxyType = dynamicproxy.ProxyTypeRoot
	startWithFiles(t, dir, root, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone))

	root2 := testRule("/", "127.0.0.1:19009", dynamicproxy.AuthMethodNone)
	root2.ProxyType = dynamicproxy.ProxyTypeRoot
	writeRuleFile(t, dir, root2)

	report, err := ReloadProxyRulesFromDisk()
	if err != nil {
		t.Fatal(err)
	}
	if !report.RootChanged {
		t.Fatalf("root.config changed but the report says it did not: %s", report.Summary())
	}
	if got := dynamicProxyRouter.Root.ActiveOrigins[0].OriginIpOrDomain; got != "127.0.0.1:19009" {
		t.Fatalf("running root origin %q, want 127.0.0.1:19009", got)
	}
	if len(runningDomains()) != 1 {
		t.Fatalf("host rules after the root change: %v", runningDomains())
	}
}

func TestReloadKeepsRunningRulesWhenAFileCannotBeRead(t *testing.T) {
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir,
		testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward),
		testRule("b.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone),
		testRule("c.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone),
	)
	// a's file is damaged, c's file is gone, b's file changes
	if err := os.WriteFile(filepath.Join(dir, "a.example.net.config"), []byte("{ not json"), 0644); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "c.example.net.config"))
	writeRuleFile(t, dir, testRule("b.example.net", "127.0.0.1:19002", dynamicproxy.AuthMethodNone))

	report, err := ReloadProxyRulesFromDisk()
	if err == nil {
		t.Fatalf("a damaged file must make the reload report an error")
	}
	if len(report.Failed) != 1 || report.Failed[0].File != "a.example.net.config" {
		t.Fatalf("failed = %+v, want a.example.net.config", report.Failed)
	}
	if got := strings.Join(runningDomains(), ","); got != "a.example.net,b.example.net,c.example.net" {
		t.Errorf("running rules = %q: nothing may be removed while a file cannot be read", got)
	}
	if got := runtimeAuthMethod(t, "a.example.net"); got != dynamicproxy.AuthMethodForward {
		t.Errorf("a.example.net lost its auth method (%d)", got)
	}
	ep, _ := dynamicProxyRouter.LoadProxy("b.example.net")
	if ep.ActiveOrigins[0].OriginIpOrDomain != "127.0.0.1:19002" {
		t.Errorf("b.example.net should still take its own change, origin %q", ep.ActiveOrigins[0].OriginIpOrDomain)
	}
}

func TestReloadRefusesAnEmptyRuleFolder(t *testing.T) {
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward))
	os.Remove(filepath.Join(dir, "a.example.net.config"))

	if _, err := ReloadProxyRulesFromDisk(); err == nil {
		t.Fatalf("an empty rule folder must not be read as 'remove every rule'")
	}
	if got := runtimeAuthMethod(t, "a.example.net"); got != dynamicproxy.AuthMethodForward {
		t.Fatalf("a.example.net changed after a refused reload (%d)", got)
	}
}

func TestReloadRefusedWhileRulesAreStillLoading(t *testing.T) {
	newProxyTestEnv(t)
	proxyRulesLoaded.Store(false)
	if _, err := ReloadProxyRulesFromDisk(); err == nil {
		t.Fatalf("a reload before the start up load finished must be refused")
	}
}

// SIGHUP can arrive before the router and the logger exist. That must be answered, not crash.
func TestReloadBeforeStartUpIsRefusedWithoutPanic(t *testing.T) {
	newProxyTestEnv(t)
	proxyRulesLoaded.Store(false)
	dynamicProxyRouter = nil
	SystemWideLogger = nil
	if _, err := runProxyReload("SIGHUP"); err == nil {
		t.Fatalf("a reload before start up must be refused")
	}
}

func TestReloadAPI(t *testing.T) {
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone))
	writeRuleFile(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward))

	rec := httptest.NewRecorder()
	ReverseProxyHandleReload(rec, httptest.NewRequest(http.MethodGet, "/api/proxy/reload", nil))
	if !strings.Contains(rec.Body.String(), "error") {
		t.Errorf("GET must be refused, got %q", rec.Body.String())
	}
	if got := runtimeAuthMethod(t, "a.example.net"); got != dynamicproxy.AuthMethodNone {
		t.Fatalf("a GET changed the running rule (%d)", got)
	}

	rec = httptest.NewRecorder()
	ReverseProxyHandleReload(rec, httptest.NewRequest(http.MethodPost, "/api/proxy/reload", nil))
	var report ProxyReloadReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("response is not the report: %q", rec.Body.String())
	}
	if len(report.Changed) != 1 || report.Changed[0] != "a.example.net" {
		t.Errorf("report = %+v", report)
	}
	if got := runtimeAuthMethod(t, "a.example.net"); got != dynamicproxy.AuthMethodForward {
		t.Errorf("POST did not apply the file (%d)", got)
	}
}

// A restart loads the certificate folder again; a reload has to as well, or a
// certificate placed next to a new rule is not found until the next restart.
func TestReloadRefreshesTheLoadedCertificates(t *testing.T) {
	dir := newProxyTestEnv(t)
	certDir := t.TempDir()
	oldManager := tlsCertManager
	t.Cleanup(func() { tlsCertManager = oldManager })
	tlsCertManager = &tlscert.Manager{CertStore: certDir, Logger: SystemWideLogger}
	startWithFiles(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone))

	if tlsCertManager.CertMatchExists("wild.example.net") {
		t.Fatal("no certificate yet, nothing should match")
	}
	if err := tlsCertManager.GenerateSelfSignedCertificate("*.example.net", []string{"*.example.net"},
		"_.example.net.pem", "_.example.net.key"); err != nil {
		t.Fatal(err)
	}
	if tlsCertManager.CertMatchExists("wild.example.net") {
		t.Fatal("the loaded list should not know the new file before a reload")
	}
	if _, err := ReloadProxyRulesFromDisk(); err != nil {
		t.Fatal(err)
	}
	if !tlsCertManager.CertMatchExists("wild.example.net") {
		t.Fatal("the reload did not refresh the loaded certificates")
	}
}
