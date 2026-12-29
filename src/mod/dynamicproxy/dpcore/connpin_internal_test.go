package dpcore

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// An upstream may close its connection at any time (keep-alive timeout,
// "Connection: close"), and the transport then dials a new one for the same
// client connection. The closed ones must not pile up for as long as the
// client connection lives.
func TestConnPinsForgetClosedUpstreamConnections(t *testing.T) {
	pins := &connPins{}
	dial := pins.trackDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		uc, _ := net.Pipe()
		return uc, nil
	})

	for i := 0; i < 3; i++ {
		uc, err := dial(context.Background(), "tcp", "upstream:80")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = uc.Close()
	}
	if _, err := dial(context.Background(), "tcp", "upstream:80"); err != nil {
		t.Fatalf("dial: %v", err)
	}

	if n := len(pins.upstreams); n != 1 {
		t.Fatalf("tracking %d upstream connections, want only the open one", n)
	}
}

// A protocol upgrade hijacks the client connection and turns the upstream
// connection of that request into a tunnel. Ending the pinning of the client
// connection must not close it.
func TestConnPinKeepsUpgradedUpstreamConnection(t *testing.T) {
	upstream := newUpgradeUpstream(t, testUpgradeProto)
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	core := NewDynamicProxyCore(target, "", &DpcoreOptions{})
	tracker := &ConnPinTracker{}
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = core.ServeHTTP(w, r, &ResponseRewriteRuleSet{
			ProxyDomain:  target.Host,
			OriginalHost: r.Host,
			AllowUpgrade: true,
			EnableNTLM:   true,
		})
	}))
	proxy.Config.ConnContext = tracker.ConnContext
	proxy.Config.ConnState = tracker.ConnState
	proxy.Start()
	t.Cleanup(proxy.Close)

	conn, br, statusLine := dialUpgrade(t, proxy.Listener.Addr().String(), testUpgradeProto)
	if !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got %q", statusLine)
	}
	hello := make([]byte, len("SERVER-HELLO"))
	if _, err := io.ReadFull(br, hello); err != nil {
		t.Fatalf("failed to read post-upgrade payload: %v", err)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("failed to write into the tunnel: %v", err)
	}
	echo := make([]byte, len("ECHO:ping"))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("tunnel closed before the upstream answered: %v", err)
	}
	if string(echo) != "ECHO:ping" {
		t.Fatalf("got %q through the tunnel, want %q", echo, "ECHO:ping")
	}
}
