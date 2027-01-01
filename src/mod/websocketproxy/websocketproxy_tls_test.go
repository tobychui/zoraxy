package websocketproxy

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

// toWebSocketURL converts a httptest server URL into its ws:// or wss:// form
func toWebSocketURL(serverURL string) string {
	return "ws" + strings.TrimPrefix(serverURL, "http")
}

// newSelfSignedBackend returns a wss:// backend with a certificate that does not
// pass verification, which closes every connection right after the upgrade
func newSelfSignedBackend(t *testing.T) *httptest.Server {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		if err := conn.Close(); err != nil {
			t.Errorf("close backend connection: %v", err)
		}
	}))
	// Failed TLS handshakes are expected here, keep them out of the test output
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	t.Cleanup(backend.Close)
	return backend
}

// dialThroughProxy opens a WebSocket connection to a proxy for target
func dialThroughProxy(t *testing.T, target string, options Options) error {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(NewProxy(u, options))
	defer proxy.Close()

	conn, _, err := websocket.DefaultDialer.Dial(toWebSocketURL(proxy.URL), nil)
	if err == nil {
		if err := conn.Close(); err != nil {
			t.Errorf("close connection: %v", err)
		}
	}
	return err
}

// Skipping certificate validation for one proxy rule must not affect other rules
func TestSkipTLSValidationDoesNotLeak(t *testing.T) {
	backend := newSelfSignedBackend(t)
	target := toWebSocketURL(backend.URL)

	if err := dialThroughProxy(t, target, Options{}); err == nil {
		t.Fatal("self-signed backend accepted before any rule skipped validation")
	}

	if err := dialThroughProxy(t, target, Options{SkipTLSValidation: true}); err != nil {
		t.Fatalf("rule with SkipTLSValidation could not connect: %v", err)
	}

	if err := dialThroughProxy(t, target, Options{}); err == nil {
		t.Error("self-signed backend accepted by a rule that validates certificates")
	}

	if websocket.DefaultDialer.TLSClientConfig != nil {
		t.Error("shared websocket.DefaultDialer was modified")
	}
}
