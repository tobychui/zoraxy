package websocketproxy

import (
	"bytes"
	"errors"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// logBuffer collects log output, it is written to by the goroutines of the proxy
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLog(t *testing.T) *logBuffer {
	t.Helper()
	logs := &logBuffer{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return logs
}

// Ending a session the normal way must not log errors, whoever ends it
func TestNormalCloseIsNotLogged(t *testing.T) {
	endings := map[string]struct {
		timeout int64
		end     func(*websocket.Conn)
	}{
		"close frame": {0, func(c *websocket.Conn) {
			_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
			_, _, _ = c.ReadMessage()
		}},
		// The test helper closes the connection later on, so only end the sending side here
		"no close frame": {0, func(c *websocket.Conn) { _ = c.NetConn().(*net.TCPConn).CloseWrite() }},
		"max lifetime":   {1, func(c *websocket.Conn) { _, _, _ = c.ReadMessage() }},
	}

	for mode, raw := range forwardingModes {
		for name, ending := range endings {
			t.Run(mode+"/"+name, func(t *testing.T) {
				logs := captureLog(t)
				conn := newTimeoutTest(t, Options{RawByteForwarding: raw, Timeout: ending.timeout}, echo)
				if err := echoOnce(conn); err != nil {
					t.Fatal(err)
				}

				ending.end(conn)
				time.Sleep(200 * time.Millisecond) // Let the proxy tear down both sides
				if out := logs.String(); strings.Contains(out, "Couldn't") {
					t.Errorf("normal close was logged as an error:\n%s", out)
				}
			})
		}
	}
}

func TestRealCloseErrorIsLogged(t *testing.T) {
	logs := captureLog(t)
	(&WebsocketProxy{}).logCloseError("Couldn't close backend connection", errors.New("unexpected failure"))
	if !strings.Contains(logs.String(), "unexpected failure") {
		t.Error("a real close error was not logged")
	}
}
