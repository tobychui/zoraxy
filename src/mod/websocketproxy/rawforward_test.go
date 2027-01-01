package websocketproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy/rewrite"
)

const testHandshakeKey = "dGhlIHNhbXBsZSBub25jZQ=="

// testFrame builds a WebSocket frame, so that tests control the framing exactly
func testFrame(first byte, payload []byte) []byte {
	frame := []byte{first}
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, byte(n))
	case n < 65536:
		frame = binary.BigEndian.AppendUint16(append(frame, 126), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, 127), uint64(n))
	}
	return append(frame, payload...)
}

// newEchoBackend upgrades every request and echoes the received bytes untouched.
// The headers of the last handshake request are sent to the returned channel.
func newEchoBackend(t *testing.T) (*httptest.Server, chan http.Header) {
	requests := make(chan http.Header, 16)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Clone()
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Errorf("close backend connection: %v", err)
			}
		}()
		if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: xmpp\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"); err != nil {
			t.Errorf("write backend handshake: %v", err)
		}
		_, _ = io.Copy(conn, rw)
	}))
	t.Cleanup(backend.Close)
	return backend, requests
}

func newTestProxy(t *testing.T, target string, options Options) *httptest.Server {
	u, err := url.Parse(toWebSocketURL(target))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(NewProxy(u, options))
	t.Cleanup(proxy.Close)
	return proxy
}

// rawHandshake sends a handshake request, followed by early bytes in the same write
func rawHandshake(t *testing.T, serverURL string, extraHeaders string, early []byte) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	u, _ := url.Parse(serverURL)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close connection: %v", err)
		}
	})
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	request := "GET /ws HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + testHandshakeKey + "\r\n" + extraHeaders + "\r\n"
	if _, err := conn.Write(append([]byte(request), early...)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, reader, response
}

// expectBytes reads len(want) bytes and compares them with want
func expectBytes(t *testing.T, r io.Reader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatalf("reading %d bytes: %v", len(want), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%d bytes were modified in transit", len(want))
	}
}

func TestRawForwardingKeepsBytes(t *testing.T) {
	backend, requests := newEchoBackend(t)
	proxy := newTestProxy(t, backend.URL, Options{RawByteForwarding: true})

	early := testFrame(0x81, []byte("sent before the handshake response"))
	conn, reader, response := rawHandshake(t, proxy.URL, "Sec-WebSocket-Protocol: xmpp\r\nSec-WebSocket-Extensions: permessage-deflate\r\n", early)
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("unexpected status %d", response.StatusCode)
	}

	// The handshake is negotiated between the two ends
	received := <-requests
	for name, want := range map[string]string{
		"Sec-Websocket-Key":        testHandshakeKey,
		"Sec-Websocket-Protocol":   "xmpp",
		"Sec-Websocket-Extensions": "permessage-deflate",
		"X-Forwarded-Proto":        "http",
	} {
		if got := received.Get(name); got != want {
			t.Errorf("backend got %s %q, want %q", name, got, want)
		}
	}
	if got := response.Header.Get("Sec-WebSocket-Protocol"); got != "xmpp" {
		t.Errorf("client got subprotocol %q", got)
	}
	if cookies := response.Header.Values("Set-Cookie"); len(cookies) != 2 {
		t.Errorf("client got cookies %v", cookies)
	}

	expectBytes(t, reader, early)

	// The echo is compared byte by byte, so any re-framing would show up
	frames := [][]byte{
		testFrame(0x81, bytes.Repeat([]byte("x"), 10240)),
		testFrame(0x82, bytes.Repeat([]byte("y"), 70000)),
		testFrame(0x01, []byte("fragmented ")),
		testFrame(0x89, []byte("ping")),
		testFrame(0x80, []byte("message")),
	}
	for _, frame := range frames {
		go func(frame []byte) {
			if _, err := conn.Write(frame); err != nil {
				t.Errorf("write frame: %v", err)
			}
		}(frame)
		expectBytes(t, reader, frame)
	}
}

// With custom websocket headers on, the handshake headers must survive the director
func TestRawForwardingCustomHeaders(t *testing.T) {
	backend, requests := newEchoBackend(t)
	proxy := newTestProxy(t, backend.URL, Options{
		RawByteForwarding: true,
		CopyAllHeaders:    true,
		UserDefinedHeaders: []*rewrite.UserDefinedHeader{
			{Direction: rewrite.HeaderDirection_ZoraxyToUpstream, Key: "X-Custom", Value: "yes"},
		},
	})

	_, _, response := rawHandshake(t, proxy.URL, "Sec-WebSocket-Protocol: xmpp\r\nAuthorization: Bearer test\r\n", nil)
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("unexpected status %d", response.StatusCode)
	}

	received := <-requests
	for name, want := range map[string]string{
		"X-Custom":               "yes",
		"Authorization":          "Bearer test",
		"Sec-Websocket-Key":      testHandshakeKey,
		"Sec-Websocket-Version":  "13",
		"Sec-Websocket-Protocol": "xmpp",
		"Upgrade":                "websocket",
	} {
		if got := received.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("backend got %s %q, want %q once", name, got, want)
		}
	}
}

func TestRawForwardingOriginCheck(t *testing.T) {
	backend, _ := newEchoBackend(t)
	const crossOrigin = "Origin: http://other.example\r\n"

	strict := newTestProxy(t, backend.URL, Options{RawByteForwarding: true})
	if _, _, response := rawHandshake(t, strict.URL, crossOrigin, nil); response.StatusCode != http.StatusForbidden {
		t.Errorf("cross origin request got status %d, want 403", response.StatusCode)
	}
	if _, _, response := rawHandshake(t, strict.URL, "Origin: "+strict.URL+"\r\n", nil); response.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("same origin request got status %d, want 101", response.StatusCode)
	}

	relaxed := newTestProxy(t, backend.URL, Options{RawByteForwarding: true, SkipOriginCheck: true})
	if _, _, response := rawHandshake(t, relaxed.URL, crossOrigin, nil); response.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("origin check disabled but got status %d, want 101", response.StatusCode)
	}
}

func TestRawForwardingTLSValidation(t *testing.T) {
	backend := newSelfSignedBackend(t)
	target := toWebSocketURL(backend.URL)

	if err := dialThroughProxy(t, target, Options{RawByteForwarding: true}); err == nil {
		t.Error("self-signed backend accepted by a rule that validates certificates")
	}
	if err := dialThroughProxy(t, target, Options{RawByteForwarding: true, SkipTLSValidation: true}); err != nil {
		t.Errorf("rule with SkipTLSValidation could not connect: %v", err)
	}
	if err := dialThroughProxy(t, target, Options{RawByteForwarding: true}); err == nil {
		t.Error("skipping validation for one rule affected another one")
	}
}

func TestRawForwardingRefusedHandshake(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "Basic")
		http.Error(w, "login first", http.StatusUnauthorized)
	}))
	defer backend.Close()
	proxy := newTestProxy(t, backend.URL, Options{RawByteForwarding: true})

	_, _, response := rawHandshake(t, proxy.URL, "", nil)
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusUnauthorized || response.Header.Get("WWW-Authenticate") != "Basic" || string(body) != "login first\n" {
		t.Errorf("backend answer not relayed: %d %q", response.StatusCode, body)
	}
}

func TestRawForwardingIdleTimeout(t *testing.T) {
	backend, _ := newEchoBackend(t)
	proxy := newTestProxy(t, backend.URL, Options{RawByteForwarding: true, Timeout: 1, EnableTimeoutRefreshOnActivity: true})
	conn, reader, _ := rawHandshake(t, proxy.URL, "", nil)

	// Traffic for longer than the timeout keeps the connection open
	frame := testFrame(0x81, []byte("still here"))
	for i := 0; i < 5; i++ {
		time.Sleep(400 * time.Millisecond)
		if _, err := conn.Write(frame); err != nil {
			t.Fatal(err)
		}
		expectBytes(t, reader, frame)
	}

	// Silence closes it
	start := time.Now()
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("expected the proxy to close the connection, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("connection closed after %v, want about 1s", elapsed)
	}
}
