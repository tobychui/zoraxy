package dpcore_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
)

// connAuthBackend imitates an upstream with connection-oriented authentication
// (like IIS with NTLM): a request carrying X-Login authenticates the whole
// connection, and every later request on that connection is served as that
// user. It answers with "<connection id>|<user>".
type connAuthBackend struct {
	*httptest.Server

	mu     sync.Mutex
	nextID int
	ids    map[net.Conn]int
	users  map[net.Conn]string
	closed chan int // ids of closed connections
}

type backendConnKey struct{}

func newConnAuthBackend(t *testing.T, useTLS bool) *connAuthBackend {
	t.Helper()
	b := &connAuthBackend{
		ids:    map[net.Conn]int{},
		users:  map[net.Conn]string{},
		closed: make(chan int, 16),
	}
	b.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Context().Value(backendConnKey{}).(net.Conn)
		b.mu.Lock()
		if login := r.Header.Get("X-Login"); login != "" {
			b.users[c] = login
		}
		id, user := b.ids[c], b.users[c]
		b.mu.Unlock()
		w.Header().Set("X-Backend-Proto", r.Proto)
		_, _ = io.WriteString(w, string(rune('0'+id))+"|"+user)
	}))
	b.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		b.mu.Lock()
		b.nextID++
		b.ids[c] = b.nextID
		b.mu.Unlock()
		return context.WithValue(ctx, backendConnKey{}, c)
	}
	b.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			b.mu.Lock()
			id := b.ids[c]
			b.mu.Unlock()
			b.closed <- id
		}
	}
	if useTLS {
		// Offer HTTP/2 like IIS does, pinned connections must not take it
		b.EnableHTTP2 = true
		b.StartTLS()
	} else {
		b.Start()
	}
	t.Cleanup(b.Close)
	return b
}

// newPinningFrontend starts a proxy in front of target. With tracked set, its
// server has the ConnPinTracker hooks installed like the Zoraxy listeners.
func newPinningFrontend(t *testing.T, target string, enableNTLM, tracked bool) *httptest.Server {
	t.Helper()
	front := newUnstartedPinningFrontend(t, target, enableNTLM, tracked)
	front.Start()
	t.Cleanup(front.Close)
	return front
}

func newUnstartedPinningFrontend(t *testing.T, target string, enableNTLM, tracked bool) *httptest.Server {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	proxy := dpcore.NewDynamicProxyCore(u, "", &dpcore.DpcoreOptions{IgnoreTLSVerification: true})
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = proxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{
			ProxyDomain:  u.Host,
			OriginalHost: r.Host,
			EnableNTLM:   enableNTLM,
		})
	}))
	if tracked {
		tracker := &dpcore.ConnPinTracker{}
		front.Config.ConnContext = tracker.ConnContext
		front.Config.ConnState = tracker.ConnState
	}
	return front
}

// assertRejected checks that a request through the proxy is answered with 421
// and that the proxy never opened a connection to the backend for it.
func assertRejected(t *testing.T, c *http.Client, url string, backend *connAuthBackend) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-Login", "alice")
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want 421", res.StatusCode)
	}
	backend.mu.Lock()
	conns := backend.nextID
	backend.mu.Unlock()
	if conns != 0 {
		t.Fatalf("proxy opened %d upstream connection(s), want none", conns)
	}
}

// newClient returns a HTTP client with its own single keep-alive connection.
func newClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{MaxConnsPerHost: 1}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func get(t *testing.T, c *http.Client, url, login string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if login != "" {
		req.Header.Set("X-Login", login)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return string(body)
}

// A client connection must keep its upstream connection, otherwise a
// multi-step handshake is spread over several upstream connections.
func TestConnPinKeepsClientOnOneUpstreamConnection(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newPinningFrontend(t, backend.URL, true, true)
	client := newClient(t)

	first := get(t, client, front.URL, "alice")
	for i := 0; i < 3; i++ {
		if got := get(t, client, front.URL, ""); got != first {
			t.Fatalf("request %d answered %q, want %q (same connection, still alice)", i, got, first)
		}
	}
}

// The upstream connection authenticated by one client must never serve
// another client.
func TestConnPinIsolatesClients(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newPinningFrontend(t, backend.URL, true, true)
	alice, bob := newClient(t), newClient(t)

	if got := get(t, alice, front.URL, "alice"); got != "1|alice" {
		t.Fatalf("alice got %q, want %q", got, "1|alice")
	}
	if got := get(t, bob, front.URL, ""); got != "2|" {
		t.Fatalf("bob got %q, want his own unauthenticated connection %q", got, "2|")
	}
	if got := get(t, alice, front.URL, ""); got != "1|alice" {
		t.Fatalf("alice got %q, want %q", got, "1|alice")
	}
}

// When the client connection closes, its upstream connection is closed too,
// so that an authenticated upstream connection cannot outlive its client.
func TestConnPinClosesUpstreamWithClient(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newPinningFrontend(t, backend.URL, true, true)
	client := newClient(t)

	get(t, client, front.URL, "alice")
	client.Transport.(*http.Transport).CloseIdleConnections()

	select {
	case id := <-backend.closed:
		if id != 1 {
			t.Fatalf("closed upstream connection %d, want 1", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream connection still open after the client connection closed")
	}

	// A new client connection starts unauthenticated on a new upstream connection
	if got := get(t, client, front.URL, ""); got != "2|" {
		t.Fatalf("new client connection got %q, want %q", got, "2|")
	}
}

// A hijacked client connection (WebSocket, CONNECT) leaves the HTTP server,
// which never reports it as closed. Its pinned upstream connection is closed
// when it is hijacked.
func TestConnPinClosesIdleUpstreamOnHijack(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newUnstartedPinningFrontend(t, backend.URL, true, true)
	proxy := front.Config.Handler
	front.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hijack" {
			proxy.ServeHTTP(w, r)
			return
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		// Stays open until the test ends, so only the hijack can close the upstream
		t.Cleanup(func() { _ = conn.Close() })
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		_ = buf.Flush()
	})
	front.Start()
	t.Cleanup(front.Close)
	client := newClient(t)

	if got := get(t, client, front.URL, "alice"); got != "1|alice" {
		t.Fatalf("got %q, want %q", got, "1|alice")
	}
	get(t, client, front.URL+"/hijack", "")

	select {
	case id := <-backend.closed:
		if id != 1 {
			t.Fatalf("closed upstream connection %d, want 1", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream connection still open after the client connection was hijacked")
	}
}

// A server without the tracker hooks (e.g. HTTP/3) cannot pin. The request
// must be rejected instead of going over the shared transport, whose pooled
// connections may be authenticated by another client.
func TestConnPinWithoutTrackerRejects(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newPinningFrontend(t, backend.URL, true, false)

	assertRejected(t, newClient(t), front.URL, backend)
}

// A request over HTTP/2 cannot be pinned either. It reaches an endpoint with
// the option enabled when the client opened the connection without SNI or for
// another host, and must be rejected for the same reason.
func TestConnPinRejectsHTTP2(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newUnstartedPinningFrontend(t, backend.URL, true, true)
	front.EnableHTTP2 = true
	front.StartTLS()
	t.Cleanup(front.Close)

	req, err := http.NewRequest(http.MethodGet, front.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	res, err := front.Client().Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatalf("test request used %s, want HTTP/2", res.Proto)
	}

	assertRejected(t, front.Client(), front.URL, backend)
}

// Without the option nothing is pinned: clients keep sharing the pooled
// upstream connections of the shared transport, also on a server with the
// tracker hooks installed.
func TestConnPinDisabledKeepsSharedPool(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newPinningFrontend(t, backend.URL, false, true)

	if got := get(t, newClient(t), front.URL, ""); got != "1|" {
		t.Fatalf("first client: got %q, want %q", got, "1|")
	}
	if got := get(t, newClient(t), front.URL, ""); got != "1|" {
		t.Fatalf("second client: got %q, want %q (the pooled upstream connection)", got, "1|")
	}
}

// Without the option, requests over HTTP/2 keep using the shared transport.
func TestConnPinLeavesHTTP2AloneWithoutOption(t *testing.T) {
	backend := newConnAuthBackend(t, false)
	front := newUnstartedPinningFrontend(t, backend.URL, false, true)
	front.EnableHTTP2 = true
	front.StartTLS()
	t.Cleanup(front.Close)

	req, err := http.NewRequest(http.MethodGet, front.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	res, err := front.Client().Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != http.StatusOK {
		t.Fatalf("got %s %d, want HTTP/2 200", res.Proto, res.StatusCode)
	}
}

// A pinned connection must speak HTTP/1.1 even when the upstream offers
// HTTP/2 in its TLS handshake.
func TestConnPinUsesHTTP11ToHTTP2Upstream(t *testing.T) {
	backend := newConnAuthBackend(t, true)
	front := newPinningFrontend(t, backend.URL, true, true)

	res, err := newClient(t).Get(front.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if got := res.Header.Get("X-Backend-Proto"); got != "HTTP/1.1" {
		t.Fatalf("upstream request used %q, want HTTP/1.1", got)
	}
}

// A pinned connection to an upstream addressed by IP still sends the request
// host as SNI, like the shared transport does.
func TestConnPinUsesRequestHostAsSNI(t *testing.T) {
	backend := newConnAuthBackend(t, true)
	var mu sync.Mutex
	var gotSNI string
	backend.TLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		gotSNI = chi.ServerName
		mu.Unlock()
		return nil, nil
	}
	front := newPinningFrontend(t, backend.URL, true, true)

	req, _ := http.NewRequest(http.MethodGet, front.URL, nil)
	req.Host = "mail.example.com"
	res, err := newClient(t).Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotSNI != "mail.example.com" {
		t.Fatalf("upstream SNI = %q, want %q", gotSNI, "mail.example.com")
	}
}
