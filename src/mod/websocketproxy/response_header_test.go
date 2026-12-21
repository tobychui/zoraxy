package websocketproxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestBackendResponseHeadersForwarded(t *testing.T) {
	for name, raw := range map[string]bool{"message": false, "raw": true} {
		t.Run(name, func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := http.Header{}
				h.Set("X-Backend-Features", "federation")
				h.Add("Set-Cookie", "a=1")
				h.Add("Set-Cookie", "b=2")
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, h)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _, _ = conn.ReadMessage()
			}))
			defer backend.Close()

			u, err := url.Parse("ws" + strings.TrimPrefix(backend.URL, "http"))
			if err != nil {
				t.Fatal(err)
			}
			front := httptest.NewServer(NewProxy(u, Options{RawByteForwarding: raw}))
			defer front.Close()

			conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(front.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()

			if got := resp.Header.Get("X-Backend-Features"); got != "federation" {
				t.Errorf("X-Backend-Features = %q, want %q", got, "federation")
			}
			if got := resp.Header.Values("Set-Cookie"); len(got) != 2 {
				t.Errorf("Set-Cookie = %q, want both cookies", got)
			}
		})
	}
}
