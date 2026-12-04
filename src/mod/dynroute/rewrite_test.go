package dynroute

import (
	"net/http"
	"strings"
	"testing"
)

func TestRedirectRewrite(t *testing.T) {
	resp := &http.Response{Header: http.Header{}, StatusCode: 302}
	resp.Header.Set("Location", "http://192.168.1.2:8080/login")
	rewriteResponse(resp, &ResolvedRoute{Redirect: &RedirectRewrite{
		From: "http://192.168.1.2:8080", To: "https://app.example.com",
	}})
	if got := resp.Header.Get("Location"); got != "https://app.example.com/login" {
		t.Fatalf("Location = %q", got)
	}
}

func TestCookieRewrite(t *testing.T) {
	resp := &http.Response{Header: http.Header{}, StatusCode: 200}
	resp.Header.Add("Set-Cookie", "sid=abc; Path=/old; Domain=internal.local; HttpOnly")
	rewriteResponse(resp, &ResolvedRoute{CookieDomain: "app.example.com", CookiePath: "/"})
	got := resp.Header.Get("Set-Cookie")
	if !strings.Contains(got, "Domain=app.example.com") || !strings.Contains(got, "Path=/") {
		t.Fatalf("cookie not rewritten: %q", got)
	}
	if !strings.Contains(got, "HttpOnly") {
		t.Fatalf("cookie attributes lost: %q", got)
	}
}

func TestInterceptErrors(t *testing.T) {
	resp := &http.Response{
		Header:     http.Header{},
		StatusCode: 502,
		Body:       http.NoBody,
	}
	rewriteResponse(resp, &ResolvedRoute{
		InterceptErrors: true,
		ErrorPage:       "upstream is down",
		ErrorStatus:     503,
	})
	if resp.StatusCode != 503 {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if string(buf[:n]) != "upstream is down" {
		t.Fatalf("body = %q", string(buf[:n]))
	}
}

func TestResponseHeaderRules(t *testing.T) {
	resp := &http.Response{Header: http.Header{}, StatusCode: 200}
	resp.Header.Set("Server", "nginx")
	resp.Header.Set("X-Old", "1")
	rewriteResponse(resp, &ResolvedRoute{
		ResponseRemove:  []string{"Server"},
		ResponseHeaders: map[string]string{"X-Edge": "zoraxy"},
	})
	if resp.Header.Get("Server") != "" {
		t.Fatal("Server header was not removed")
	}
	if resp.Header.Get("X-Edge") != "zoraxy" {
		t.Fatal("X-Edge header was not set")
	}
}

func TestIsUpgradeRequest(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	r.Header.Set("Connection", "keep-alive, Upgrade")
	r.Header.Set("Upgrade", "websocket")
	if !isUpgradeRequest(r) {
		t.Fatal("websocket upgrade not detected")
	}
	r2 := &http.Request{Header: http.Header{}}
	if isUpgradeRequest(r2) {
		t.Fatal("plain request treated as upgrade")
	}
}
