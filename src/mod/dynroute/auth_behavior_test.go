package dynroute

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func serveHandler(t *testing.T, e *Engine, ruleID, host string) *httptest.ResponseRecorder {
	t.Helper()
	tgt, err := e.ResolveForEndpoint(ruleID, host, nil)
	if err != nil {
		t.Fatalf("resolve %s: %v", host, err)
	}
	rec := httptest.NewRecorder()
	tgt.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "http://"+host+"/", nil))
	return rec
}

// Lua-side auth: reject is answered directly, upstream never hit.
func TestRejectSelfAuth(t *testing.T) {
	var upstreamCalls int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Rules = []*Rule{ruleWithScript("r1", `
local cookie = zoraxy.getHeader("Cookie") or ""
if not cookie:find("session=", 1, true) then
    return { reject = { status = 401, body = "login required" } }
end
return { upstream = "`+upAddr+`", scheme = "http", auth = false }`)}
	e := engineFromConfig(t, cfg)

	rec := serveHandler(t, e, "r1", "app.example.com")
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "login required") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&upstreamCalls) != 0 {
		t.Fatal("upstream hit despite reject")
	}
}

// Go-side auth via flag: auth=true calls TinyAuth per request; deny -> 401.
func TestAuthRequiredCallsTinyAuth(t *testing.T) {
	var upstreamCalls, authCalls int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&authCalls, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authSrv.Close()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Auth.Enabled = true
	cfg.Auth.Endpoint = authSrv.URL
	cfg.Rules = []*Rule{ruleWithScript("r1", fmt.Sprintf(
		`return { upstream = %q, scheme = "http", auth = true }`, upAddr))}
	e := engineFromConfig(t, cfg)

	if rec := serveHandler(t, e, "r1", "app.example.com"); rec.Code != 401 {
		t.Fatalf("want 401 got %d", rec.Code)
	}
	if atomic.LoadInt32(&upstreamCalls) != 0 {
		t.Fatal("upstream hit despite auth failure")
	}
	if atomic.LoadInt32(&authCalls) == 0 {
		t.Fatal("TinyAuth not called")
	}
}

// Auth.Enabled=false is a master switch: auth=true routes are not checked.
func TestAuthMasterSwitchOff(t *testing.T) {
	var upstreamCalls, authCalls int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		w.WriteHeader(200)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&authCalls, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authSrv.Close()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Auth.Enabled = false // master off
	cfg.Auth.Endpoint = authSrv.URL
	cfg.Rules = []*Rule{ruleWithScript("r1", fmt.Sprintf(
		`return { upstream = %q, scheme = "http", auth = true }`, upAddr))}
	e := engineFromConfig(t, cfg)

	if rec := serveHandler(t, e, "r1", "app.example.com"); rec.Code != 200 {
		t.Fatalf("want 200 (auth off) got %d", rec.Code)
	}
	if atomic.LoadInt32(&authCalls) != 0 {
		t.Fatal("TinyAuth called despite master off")
	}
}

// fakeForwardAuth records calls and denies (or allows) without any network.
type fakeForwardAuth struct {
	calls  int32
	denied bool
}

func (f *fakeForwardAuth) Authenticate(w http.ResponseWriter, r *http.Request) error {
	atomic.AddInt32(&f.calls, 1)
	if f.denied {
		w.WriteHeader(http.StatusUnauthorized)
		return fmt.Errorf("unauthorized")
	}
	return nil
}

// With a shared forward auth wired in, auth=true routes call it; auth=false skip it.
func TestForwardAuthPreferredAndSkippable(t *testing.T) {
	var upstreamCalls int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		w.WriteHeader(200)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Auth.Enabled = true
	cfg.Rules = []*Rule{
		ruleWithScript("need", fmt.Sprintf(`return { upstream = %q, scheme = "http", auth = true }`, upAddr)),
		ruleWithScript("open", fmt.Sprintf(`return { upstream = %q, scheme = "http", auth = false }`, upAddr)),
	}
	e := engineFromConfig(t, cfg)
	fa := &fakeForwardAuth{}
	e.SetForwardAuthenticator(fa)

	// auth=true -> forward auth called; allowed -> upstream reached.
	if rec := serveHandler(t, e, "need", "app.example.com"); rec.Code != 200 {
		t.Fatalf("want 200 got %d", rec.Code)
	}
	if atomic.LoadInt32(&fa.calls) != 1 {
		t.Fatalf("forward auth calls = %d, want 1", fa.calls)
	}

	// auth=false -> forward auth NOT called, upstream reached directly.
	before := atomic.LoadInt32(&fa.calls)
	if rec := serveHandler(t, e, "open", "app.example.com"); rec.Code != 200 {
		t.Fatalf("want 200 got %d", rec.Code)
	}
	if atomic.LoadInt32(&fa.calls) != before {
		t.Fatal("forward auth called despite auth=false")
	}
}

// A denying forward auth blocks the upstream and returns its status.
func TestForwardAuthDenies(t *testing.T) {
	var upstreamCalls int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Auth.Enabled = true
	cfg.Rules = []*Rule{ruleWithScript("need", fmt.Sprintf(
		`return { upstream = %q, scheme = "http", auth = true }`, upAddr))}
	e := engineFromConfig(t, cfg)
	e.SetForwardAuthenticator(&fakeForwardAuth{denied: true})

	if rec := serveHandler(t, e, "need", "app.example.com"); rec.Code != 401 {
		t.Fatalf("want 401 got %d", rec.Code)
	}
	if atomic.LoadInt32(&upstreamCalls) != 0 {
		t.Fatal("upstream hit despite forward-auth denial")
	}
}
