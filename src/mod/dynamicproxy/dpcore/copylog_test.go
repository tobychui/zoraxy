package dpcore

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A client leaving early is normal and must not be logged, a response cut short by the
// upstream or by the write timeout of the proxy must be
func TestResponseCopyErrorLogging(t *testing.T) {
	endless := func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 64*1024)
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}
	truncated := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("too short"))
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}

	tests := []struct {
		name         string
		upstream     http.HandlerFunc
		writeTimeout time.Duration
		client       func(body io.ReadCloser, done <-chan struct{})
		wantLog      bool
	}{
		{"client aborts", endless, 0, func(body io.ReadCloser, _ <-chan struct{}) { _ = body.Close() }, false},
		{"upstream aborts", truncated, 0, func(body io.ReadCloser, _ <-chan struct{}) { _, _ = io.Copy(io.Discard, body) }, true},
		{"write timeout", endless, 300 * time.Millisecond, func(_ io.ReadCloser, done <-chan struct{}) { <-done }, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			upstream := httptest.NewServer(tt.upstream)
			defer upstream.Close()
			target, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}

			var logs bytes.Buffer // Only read after the handler is done
			core := NewDynamicProxyCore(target, "", &DpcoreOptions{})
			core.ErrorLog = log.New(&logs, "", 0)

			done := make(chan struct{})
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				_, _ = core.ServeHTTP(w, r, &ResponseRewriteRuleSet{ProxyDomain: target.Host, OriginalHost: r.Host})
			}))
			proxy.Config.WriteTimeout = tt.writeTimeout
			proxy.Start()
			defer proxy.Close()

			resp, err := http.Get(proxy.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			tt.client(resp.Body, done)

			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("proxy handler did not return")
			}
			if got := strings.Contains(logs.String(), "http: proxy error"); got != tt.wantLog {
				t.Errorf("logged = %v, want %v. Log output:\n%s", got, tt.wantLog, logs.String())
			}
		})
	}
}
