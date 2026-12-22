package dpcore

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// untouchedBody records whether anything was read from it
type untouchedBody struct{ read atomic.Bool }

func (b *untouchedBody) Read([]byte) (int, error) {
	b.read.Store(true)
	return 0, io.EOF
}

func (b *untouchedBody) Close() error { return nil }

// A gRPC request body goes to the transport as it came: no probe read and no
// wrapper. Probing would hold a bidirectional stream, which writes only after
// it has the response headers, back for the whole probe timeout.
func TestMarkEmptyBodyLeavesGRPCAlone(t *testing.T) {
	cases := []struct {
		contentType string
		probed      bool
	}{
		{contentType: "application/grpc"},
		{contentType: "application/grpc+proto"},
		{contentType: "Application/GRPC-Web-Text"},
		{contentType: " application/grpc+json; charset=utf-8"},
		// Control: anything else is still probed, and an empty body replaced
		{contentType: "application/json", probed: true},
		{contentType: "", probed: true},
	}
	for _, tc := range cases {
		t.Run("Content-Type="+tc.contentType, func(t *testing.T) {
			body := &untouchedBody{}
			req := &http.Request{
				Method:        http.MethodPost,
				Header:        http.Header{},
				ContentLength: -1,
				Body:          body,
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}

			markEmptyBody(req)

			if tc.probed {
				if !body.read.Load() || req.Body != http.NoBody {
					t.Fatalf("an empty non-gRPC body was not probed and replaced with http.NoBody")
				}
				return
			}
			if body.read.Load() {
				t.Fatal("the gRPC request body was read before the request was forwarded")
			}
			if req.Body != body || req.ContentLength != -1 {
				t.Fatalf("the gRPC request body was replaced: Body=%T ContentLength=%d", req.Body, req.ContentLength)
			}
		})
	}
}

// A gRPC call ends with grpc-status in the response trailers, and without it
// the client fails the call. Native gRPC servers (grpc-go's grpc.Server,
// grpc-java, tonic, ...) send it without announcing it in a Trailer header,
// grpc-go's ServeHTTP handler announces it. Both have to reach the client. The
// upstream has to see "TE: trailers" too, gRPC servers may refuse calls without.
func TestGRPCTrailersReachClient(t *testing.T) {
	for _, announced := range []bool{false, true} {
		name := "unannounced trailers"
		if announced {
			name = "announced trailers"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gotTE := make(chan string, 1)
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotTE <- r.Header.Get("Te")
				_, _ = io.Copy(io.Discard, r.Body)

				prefix := http.TrailerPrefix
				if announced {
					w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
					prefix = ""
				}
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0, 0, 0, 0, 0}) // an empty gRPC message
				w.(http.Flusher).Flush()
				w.Header().Set(prefix+"Grpc-Status", "0")
				w.Header().Set(prefix+"Grpc-Message", "ok")
			}))
			upstream.EnableHTTP2 = true
			upstream.StartTLS()
			defer upstream.Close()

			target, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			proxy := newHTTP2ProxyTo(t, target, &DpcoreOptions{IgnoreTLSVerification: true})

			req, err := http.NewRequest(http.MethodPost, proxy.URL+"/svc.Greeter/SayHello", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("Te", "trailers")

			client := proxy.Client()
			client.Timeout = 5 * time.Second
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.ProtoMajor != 2 {
				t.Fatalf("expected HTTP/2 between client and proxy, got %s", resp.Proto)
			}

			if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
				t.Fatalf("trailer Grpc-Status = %q, want %q (trailers: %v)", got, "0", resp.Trailer)
			}
			if got := resp.Trailer.Get("Grpc-Message"); got != "ok" {
				t.Fatalf("trailer Grpc-Message = %q, want %q", got, "ok")
			}
			if got := resp.Header.Get("Grpc-Status"); got != "" {
				t.Fatalf("Grpc-Status leaked into the response headers: %q", got)
			}

			select {
			case te := <-gotTE:
				if te != "trailers" {
					t.Fatalf("upstream got TE = %q, want %q", te, "trailers")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the request never reached the upstream")
			}
		})
	}
}
