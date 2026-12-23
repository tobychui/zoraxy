package dynamicproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/dynamicproxy/redirection"
	"imuslab.com/zoraxy/mod/info/logger"
)

const accessLogTestDownload = 3 << 20

// newAccessLogTestProxy starts a proxy server with one upstream and returns its log folder
func newAccessLogTestProxy(t *testing.T, accessLog bool, http2 bool) (*httptest.Server, string) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
			conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			messageType, message, err := conn.ReadMessage()
			if err == nil {
				_ = conn.WriteMessage(messageType, message)
			}
		case "/stream":
			_, _ = io.WriteString(w, "first")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/download":
			_, _ = w.Write(make([]byte, accessLogTestDownload))
		default:
			_, _ = io.WriteString(w, "hello")
		}
	}))
	t.Cleanup(upstream.Close)

	folder := t.TempDir()
	l, err := logger.NewLogger("zr", folder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	if err := l.ApplyLogConfig(&logger.LogConfig{AccessLog: accessLog}); err != nil {
		t.Fatal(err)
	}

	router := newTestRateLimitRouter(t, false)
	router.Option.Logger = l
	router.Option.RedirectRuleTable, err = redirection.NewRuleTable(filepath.Join(t.TempDir(), "redirect"), false, false, l)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Option.RedirectRuleTable.AddRedirectRule("old.example.com", "https://new.example.com/", false, 302, false, "all"); err != nil {
		t.Fatal(err)
	}
	router.ProxyEndpoints = &sync.Map{}
	router.loadBalancer = loadbalance.NewLoadBalancer(&loadbalance.Options{Logger: l})
	t.Cleanup(router.loadBalancer.Close)

	addHost := func(endpoint *ProxyEndpoint) {
		endpoint.ProxyType = ProxyTypeHost
		endpoint.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: strings.TrimPrefix(upstream.URL, "http://"), Weight: 1}}
		if endpoint.AuthenticationProvider == nil {
			endpoint.AuthenticationProvider = &AuthenticationProvider{AuthMethod: AuthMethodNone}
		}
		endpoint, err := router.PrepareProxyRoute(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		router.ProxyEndpoints.Store(endpoint.RootOrMatchingDomain, endpoint)
	}
	addHost(&ProxyEndpoint{RootOrMatchingDomain: "app.example.com"})
	addHost(&ProxyEndpoint{RootOrMatchingDomain: "quiet.example.com", DisableLogging: true})
	addHost(&ProxyEndpoint{RootOrMatchingDomain: "errors.example.com", DisableSuccRequestLogging: true})
	addHost(&ProxyEndpoint{RootOrMatchingDomain: "login.example.com", AuthenticationProvider: &AuthenticationProvider{
		AuthMethod:           AuthMethodBasic,
		BasicAuthCredentials: []*BasicAuthCredentials{{Username: "alice", PasswordHash: auth.Hash("example-password")}},
	}})

	server := httptest.NewUnstartedServer(&ProxyHandler{Parent: router})
	server.EnableHTTP2 = http2
	if http2 {
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	return server, folder
}

// waitForAccessLog returns the entries by path once there are count of them
func waitForAccessLog(t *testing.T, folder string, count int) map[string]map[string]string {
	t.Helper()
	var content []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		content, _ = os.ReadFile(filepath.Join(folder, "access.log"))
		if bytes.Count(content, []byte("\n")) >= count {
			break
		}
	}
	entries := map[string]map[string]string{}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != count {
		t.Fatalf("got %d lines, want %d:\n%s", len(lines), count, content)
	}
	for _, line := range lines {
		entry := map[string]string{}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid line %q: %v", line, err)
		}
		entries[entry["path"]] = entry
	}
	return entries
}

func accessLogTestRequest(t *testing.T, server *httptest.Server, host string, path string, user string, password string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = host
	if user != "" {
		request.SetBasicAuth(user, password)
	}
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}
}

func TestAccessLogOfProxiedRequests(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		server, folder := newAccessLogTestProxy(t, true, http2)
		accessLogTestRequest(t, server, "app.example.com", "/page?q=1", "", "")
		accessLogTestRequest(t, server, "app.example.com", "/download", "", "")
		accessLogTestRequest(t, server, "quiet.example.com", "/quiet", "", "")
		accessLogTestRequest(t, server, "errors.example.com", "/succeeded", "", "")
		accessLogTestRequest(t, server, "old.example.com", "/moved", "", "")
		accessLogTestRequest(t, server, "login.example.com", "/no-login", "", "")
		accessLogTestRequest(t, server, "login.example.com", "/wrong-login", "alice", "typo")
		accessLogTestRequest(t, server, "login.example.com", "/login", "alice", "example-password")

		protocol := "HTTP/1.1"
		if http2 {
			protocol = "HTTP/2.0"
		}
		entries := waitForAccessLog(t, folder, 6)
		for path, want := range map[string]map[string]string{
			"/page?q=1":    {"host": "app.example.com", "status": "200", "bytes": "5", "client_ip": "127.0.0.1", "remote_user": ""},
			"/download":    {"host": "app.example.com", "status": "200", "bytes": "3145728"},
			"/moved":       {"host": "old.example.com", "status": "302", "upstream_time": ""},
			"/no-login":    {"host": "login.example.com", "status": "401", "remote_user": "", "upstream_time": ""},
			"/wrong-login": {"host": "login.example.com", "status": "401", "remote_user": ""},
			"/login":       {"host": "login.example.com", "status": "200", "remote_user": "alice"},
		} {
			for key, value := range want {
				if got := entries[path][key]; got != value {
					t.Errorf("%s %s: %s = %q, want %q", protocol, path, key, got, value)
				}
			}
			if got := entries[path]["protocol"]; got != protocol {
				t.Errorf("%s: protocol = %q, want %q", path, got, protocol)
			}
		}
		if entries["/page?q=1"]["upstream_time"] == "" {
			t.Error("no upstream time for a proxied request")
		}
	}
}

func TestAccessLogOfClientAbort(t *testing.T) {
	server, folder := newAccessLogTestProxy(t, true, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "app.example.com"
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	// The start of the response arrives while the upstream is still sending, so it is flushed
	if _, err := io.ReadFull(response.Body, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()

	entry := waitForAccessLog(t, folder, 1)["/stream"]
	if entry["status"] != "200" || entry["bytes"] != "5" {
		t.Errorf("unexpected entry %v", entry)
	}
}

func TestAccessLogOfWebSocket(t *testing.T) {
	server, folder := newAccessLogTestProxy(t, true, false)
	message := strings.Repeat("x", 1000)
	conn, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/ws", http.Header{"Host": {"app.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	defer func() { _ = response.Body.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(folder, "access.log")); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(filepath.Join(folder, "access.log")); len(content) != 0 {
		t.Errorf("logged while the connection is open: %s", content)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(message)); err != nil {
		t.Fatal(err)
	}
	if _, reply, err := conn.ReadMessage(); err != nil || string(reply) != message {
		t.Fatalf("unexpected reply: %v", err)
	}
	_ = conn.Close()

	entry := waitForAccessLog(t, folder, 1)["/ws"]
	var sent, duration float64
	_ = json.Unmarshal([]byte(entry["bytes"]), &sent)
	_ = json.Unmarshal([]byte(entry["request_time"]), &duration)
	if entry["status"] != "101" || sent < 1000 || sent > 1500 || duration < 0.1 {
		t.Errorf("unexpected entry %v", entry)
	}
}

// The traffic log is read by the log viewer and by other programs, so its lines
// must be the same with and without the access log
func TestAccessLogKeepsTrafficLog(t *testing.T) {
	variable := regexp.MustCompile(`(?m)^\[[^\]]*\]|127\.0\.0\.1:\d+`) // Time and upstream port
	var logs []string
	for _, accessLog := range []bool{false, true} {
		server, folder := newAccessLogTestProxy(t, accessLog, false)
		for i, path := range []string{"/page?q=1", "/wrong-login", "/moved"} {
			host := []string{"app.example.com", "login.example.com", "old.example.com"}[i]
			accessLogTestRequest(t, server, host, path, "", "")
			// Lines are written asynchronously, wait for each to keep the order
			files, err := filepath.Glob(filepath.Join(folder, "zr_*.log"))
			if err != nil || len(files) != 1 {
				t.Fatalf("unexpected log files %v: %v", files, err)
			}
			var content []byte
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				if content, _ = os.ReadFile(files[0]); bytes.Contains(content, []byte(path)) {
					break
				}
			}
			if i == 2 {
				var requests []string
				for _, line := range strings.Split(variable.ReplaceAllString(string(content), ""), "\n") {
					if strings.Contains(line, "[client:") {
						requests = append(requests, line)
					}
				}
				if len(requests) != 3 {
					t.Fatalf("got %d traffic log lines, want 3:\n%s", len(requests), content)
				}
				logs = append(logs, strings.Join(requests, "\n"))
			}
		}
	}
	if logs[0] != logs[1] {
		t.Errorf("traffic log changed\nwithout access log:\n%s\nwith access log:\n%s", logs[0], logs[1])
	}
}
