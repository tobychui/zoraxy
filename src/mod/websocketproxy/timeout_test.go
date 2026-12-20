package websocketproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Both forwarding modes must apply the connection timeout the same way
var forwardingModes = map[string]bool{"message": false, "raw": true}

// newTimeoutTest connects to a backend running handler through a proxy
func newTimeoutTest(t *testing.T, options Options, handler func(*websocket.Conn)) *websocket.Conn {
	t.Helper()
	upgrader := websocket.Upgrader{}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Errorf("close backend connection: %v", err)
			}
		}()
		handler(conn)
	}))
	t.Cleanup(backend.Close)

	proxy := newTestProxy(t, backend.URL, options)
	conn, _, err := websocket.DefaultDialer.Dial(toWebSocketURL(proxy.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close connection: %v", err)
		}
	})
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func echo(conn *websocket.Conn) {
	for {
		msgType, msg, err := conn.ReadMessage()
		if err != nil || conn.WriteMessage(msgType, msg) != nil {
			return
		}
	}
}

// echoOnce sends a message and waits for the backend to return it
func echoOnce(conn *websocket.Conn) error {
	if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		return err
	}
	_, _, err := conn.ReadMessage()
	return err
}

func TestHasConnectionTimeout(t *testing.T) {
	for _, c := range []struct {
		timeout int64
		refresh bool
		want    bool
	}{
		{0, false, false}, // No limit, rules left at defaults must not be cut off
		{60, false, true},
		{0, true, true},
		{60, true, true},
	} {
		w := &WebsocketProxy{Options: Options{Timeout: c.timeout, EnableTimeoutRefreshOnActivity: c.refresh}}
		if got := w.hasConnectionTimeout(); got != c.want {
			t.Errorf("timeout %d, refresh %v: got %v, want %v", c.timeout, c.refresh, got, c.want)
		}
	}
}

// Without refresh the timeout ends the connection even if it is busy
func TestMaxLifetime(t *testing.T) {
	for name, raw := range forwardingModes {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			conn := newTimeoutTest(t, Options{RawByteForwarding: raw, Timeout: 1}, echo)
			for echoOnce(conn) == nil {
				if time.Since(start) > 4*time.Second {
					t.Fatal("connection outlived its 1s lifetime")
				}
				time.Sleep(100 * time.Millisecond)
			}
			if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
				t.Errorf("connection closed after %v, want about 1s", elapsed)
			}
		})
	}
}

func TestIdleTimeoutClosesSilentConnection(t *testing.T) {
	for name, raw := range forwardingModes {
		t.Run(name, func(t *testing.T) {
			conn := newTimeoutTest(t, Options{RawByteForwarding: raw, Timeout: 1, EnableTimeoutRefreshOnActivity: true}, echo)
			if err := echoOnce(conn); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			if echoOnce(conn) == nil {
				t.Error("silent connection still open after the idle timeout")
			}
		})
	}
}

// Messages going only one way are activity too. The close frame sent afterwards
// must still reach the other side.
func TestIdleTimeoutOneWayTraffic(t *testing.T) {
	const interval = 250 * time.Millisecond
	const count = 10 // 2.5 seconds of traffic with a 1 second timeout

	for name, raw := range forwardingModes {
		options := Options{RawByteForwarding: raw, Timeout: 1, EnableTimeoutRefreshOnActivity: true}
		expectClose := func(t *testing.T, err error) {
			t.Helper()
			if !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				t.Errorf("close frame not relayed, got %v", err)
			}
		}
		sendAll := func(conn *websocket.Conn) error {
			for i := 0; i < count; i++ {
				time.Sleep(interval)
				if err := conn.WriteMessage(websocket.TextMessage, []byte("tick")); err != nil {
					return err
				}
			}
			return nil
		}
		receiveAll := func(t *testing.T, conn *websocket.Conn) {
			t.Helper()
			for i := 0; i < count; i++ {
				if _, _, err := conn.ReadMessage(); err != nil {
					t.Fatalf("connection lost after %d of %d messages: %v", i, count, err)
				}
			}
		}
		closeNormally := func(conn *websocket.Conn) {
			if err := conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "done"), time.Now().Add(time.Second)); err != nil {
				t.Errorf("write close control: %v", err)
			}
		}

		t.Run(name+"/backend to client", func(t *testing.T) {
			closed := make(chan error, 1)
			conn := newTimeoutTest(t, options, func(backend *websocket.Conn) {
				go func() {
					if err := sendAll(backend); err != nil {
						t.Errorf("send messages: %v", err)
					}
				}()
				_, _, err := backend.ReadMessage()
				closed <- err
			})
			receiveAll(t, conn)
			closeNormally(conn)
			select {
			case err := <-closed:
				expectClose(t, err)
			case <-time.After(5 * time.Second):
				t.Error("backend never saw the connection close")
			}
		})

		t.Run(name+"/client to backend", func(t *testing.T) {
			received := make(chan struct{}, count)
			conn := newTimeoutTest(t, options, func(backend *websocket.Conn) {
				for i := 0; i < count; i++ {
					if _, _, err := backend.ReadMessage(); err != nil {
						return
					}
					received <- struct{}{}
				}
				closeNormally(backend)
				_, _, _ = backend.ReadMessage()
			})
			if err := sendAll(conn); err != nil {
				t.Fatal(err)
			}
			_, _, err := conn.ReadMessage()
			if len(received) != count {
				t.Fatalf("backend got %d of %d messages", len(received), count)
			}
			expectClose(t, err)
		})
	}
}
