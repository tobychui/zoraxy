package plugins

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// sniffServer is a fake plugin on 127.0.0.1 with a sniff and an ingress
// endpoint. It counts TCP connections and the sniff calls that arrived.
type sniffServer struct {
	conns, sniffs atomic.Int64
	started       chan struct{} // one entry per sniff call that arrived
}

func startCountingSniffer(t testing.TB, sniff, ingress http.HandlerFunc) (*Plugin, *sniffServer, func()) {
	t.Helper()
	s := &sniffServer{started: make(chan struct{}, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("/sniff/", func(w http.ResponseWriter, r *http.Request) {
		s.sniffs.Add(1)
		select {
		case s.started <- struct{}{}:
		default:
		}
		sniff(w, r)
	})
	if ingress != nil {
		mux.HandleFunc("/ingress/", ingress)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, ConnState: func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			s.conns.Add(1)
		}
	}}
	go func() { _ = srv.Serve(ln) }()
	p := &Plugin{Enabled: true, AssignedPort: ln.Addr().(*net.TCPAddr).Port, Spec: &zoraxy_plugin.IntroSpect{
		ID: "org.example.sniffer", DynamicCaptureSniff: "/sniff", DynamicCaptureIngress: "/ingress",
	}}
	if err := p.StartDynamicForwardRouter(); err != nil {
		t.Fatal(err)
	}
	return p, s, func() { _ = srv.Close() }
}

// skip answers 501 with a short body, the way a sniffer passes a request on.
func skip(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte("skip"))
}

// hang does not answer until the call is given up.
func hang(w http.ResponseWriter, r *http.Request) {
	<-r.Context().Done()
}

func (s *sniffServer) waitStarted(t *testing.T) {
	t.Helper()
	select {
	case <-s.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the sniff call never reached the plugin")
	}
}

// sniffedURI is the request URI the sniff call carries.
func sniffedURI(t *testing.T, r *http.Request) string {
	t.Helper()
	var p zoraxy_plugin.DynamicSniffForwardRequest
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		t.Error(err)
	}
	return p.RequestURI
}

// withSniffTimeout changes the package-wide sniff timeout for one test, so
// tests that use it must not run in parallel.
func withSniffTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := sniffTimeout
	sniffTimeout = d
	t.Cleanup(func() { sniffTimeout = old })
}

// sniffParallel sends n requests through the sniffer, c at a time.
func sniffParallel(p *Plugin, n, c int) {
	var wg sync.WaitGroup
	jobs := make(chan int)
	for i := 0; i < c; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				req := httptest.NewRequest("GET", "http://example.com/a?b="+strconv.Itoa(j), nil)
				p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5")
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

// BenchmarkSniffParallel: 32 requests in flight, the way a busy route sends them.
func BenchmarkSniffParallel(b *testing.B) {
	p, s, stop := startCountingSniffer(b, skip, nil)
	defer stop()
	b.ResetTimer()
	sniffParallel(p, b.N, 32)
	b.StopTimer()
	b.ReportMetric(float64(s.conns.Load()), "tcp-conns")
	b.ReportMetric(float64(s.conns.Load())/float64(b.N), "conns/op")
}

// Sequential sniff calls reuse one connection; parallel calls keep a bounded
// pool instead of opening a new connection for most requests.
func TestSniffReusesConnections(t *testing.T) {
	p, s, stop := startCountingSniffer(t, skip, nil)
	defer stop()
	sniffParallel(p, 200, 1)
	if got := s.sniffs.Load(); got != 200 {
		t.Fatalf("want 200 sniff calls at the plugin, got %d", got)
	}
	if n := s.conns.Load(); n != 1 {
		t.Fatalf("200 sequential sniff calls opened %d connections, want 1", n)
	}
	sniffParallel(p, 2000, 32)
	if got := s.sniffs.Load(); got != 2200 {
		t.Fatalf("want 2200 sniff calls at the plugin, got %d", got)
	}
	if n := s.conns.Load(); n > 1+64 {
		t.Fatalf("2000 sniff calls, 32 at a time, opened %d connections, want at most 65", n)
	}
}

// A plugin that does not answer is skipped after the timeout, like a plugin
// that is not running, instead of holding the request forever.
func TestSniffTimeoutSkipsAHangingPlugin(t *testing.T) {
	withSniffTimeout(t, 300*time.Millisecond)
	p, s, stop := startCountingSniffer(t, hang, nil)
	defer stop()
	type result struct {
		handled bool
		denial  *Denial
		took    time.Duration
	}
	done := make(chan result, 1)
	go func() {
		start := time.Now()
		h, d := p.HandleDynamicRoute(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
		done <- result{h, d, time.Since(start)}
	}()
	s.waitStarted(t)
	select {
	case r := <-done:
		if r.handled || r.denial != nil {
			t.Fatalf("a timed-out plugin must be skipped, got handled=%v denial=%v", r.handled, r.denial)
		}
		if r.took < 250*time.Millisecond || r.took > 3*time.Second {
			t.Fatalf("skipped after %s, want about the 300 ms timeout", r.took)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request still waits for a plugin that does not answer")
	}
}

// When the request is abandoned while the plugin decides, the sniff call
// stops and nothing is forwarded.
func TestSniffStopsWhenTheClientLeaves(t *testing.T) {
	p, s, stop := startCountingSniffer(t, hang, nil)
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "http://example.com/", nil).WithContext(ctx)
	done := make(chan bool, 1)
	go func() {
		h, _ := p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5")
		done <- h
	}()
	s.waitStarted(t)
	select {
	case <-done:
		t.Fatal("returned before the client left")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case handled := <-done:
		if !handled {
			t.Fatal("an abandoned request must not be forwarded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sniff call does not stop when the client leaves")
	}
}

// A request the plugin takes over (200) goes on to the ingress only after the
// sniff call has finished: the ingress response may outlive the sniff
// timeout, and the sniff connection serves the next request meanwhile.
func TestSniffConnectionIsFreeDuringALongIngress(t *testing.T) {
	withSniffTimeout(t, 200*time.Millisecond)
	release := make(chan struct{})
	inIngress := make(chan struct{}, 1)
	p, s, stop := startCountingSniffer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(sniffedURI(t, r), "/take") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("taken, with a short answer body"))
			return
		}
		skip(w, r)
	}, func(w http.ResponseWriter, r *http.Request) {
		inIngress <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ingress done"))
	})
	defer stop()
	rec := httptest.NewRecorder()
	first := make(chan bool, 1)
	go func() {
		h, _ := p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/take", nil), "203.0.113.5")
		first <- h
	}()
	select {
	case <-inIngress:
	case <-time.After(5 * time.Second):
		t.Fatal("the taken request never reached the ingress")
	}
	before := s.conns.Load() // the sniff connection and the ingress connection
	p.HandleDynamicRoute(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.com/other", nil), "203.0.113.5")
	if n := s.conns.Load(); n != before {
		t.Fatalf("the sniff connection was still busy during the ingress: %d -> %d connections", before, n)
	}
	time.Sleep(400 * time.Millisecond) // past the sniff timeout
	close(release)
	select {
	case handled := <-first:
		if !handled {
			t.Fatal("the taken request must be handled")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the taken request never finished")
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "ingress done" {
		t.Fatalf("the ingress response must outlive the sniff timeout, got %d %q", rec.Code, rec.Body.String())
	}
	if got := s.sniffs.Load(); got != 2 {
		t.Fatalf("want 2 sniff calls, got %d", got)
	}
}

// A plugin that sends its answer but keeps the body open must not delay the
// request until the sniff timeout: only a short answer of known length is read.
func TestSniffDoesNotWaitForAnOpenAnswerBody(t *testing.T) {
	withSniffTimeout(t, 10*time.Second)
	p, _, stop := startCountingSniffer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush() // answer sent, body left open
		<-r.Context().Done()
	}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ingress done"))
	})
	defer stop()
	rec := httptest.NewRecorder()
	type result struct {
		handled bool
		took    time.Duration
	}
	done := make(chan result, 1)
	go func() {
		start := time.Now()
		h, _ := p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
		done <- result{h, time.Since(start)}
	}()
	select {
	case r := <-done:
		if !r.handled || rec.Code != http.StatusOK || rec.Body.String() != "ingress done" {
			t.Fatalf("the taken request must reach the ingress, got handled=%v %d %q", r.handled, rec.Code, rec.Body.String())
		}
		if r.took > 5*time.Second {
			t.Fatalf("the request waited %s for the open answer body (timeout 10 s)", r.took)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the taken request never finished")
	}
}

// A plugin that is not running is skipped at once.
func TestSniffSkipsAPluginThatIsNotRunning(t *testing.T) {
	p, _, stop := startCountingSniffer(t, skip, nil)
	stop()
	start := time.Now()
	handled, denial := p.HandleDynamicRoute(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
	if handled || denial != nil {
		t.Fatalf("a plugin that is not running must be skipped, got handled=%v denial=%v", handled, denial)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("skipping a plugin that is not running took %s", took)
	}
}

// The status and headers are the plugin's answer: when the rest of a short
// answer is cut off or does not arrive in time, a deny still denies and a
// take still goes to the ingress.
func TestSniffKeepsTheAnswerWhenItsBodyDoesNotArrive(t *testing.T) {
	withSniffTimeout(t, 300*time.Millisecond)
	stalled := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(status)
			_, _ = w.Write([]byte("only a part"))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		}
	}
	cut := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprintf(buf, "HTTP/1.1 %d Answer\r\nContent-Length: 100\r\n\r\nonly a part", status)
			_ = buf.Flush()
		}
	}
	deny := int(zoraxy_plugin.ControlStatusCode_DENY)
	for _, tc := range []struct {
		name  string
		sniff http.HandlerFunc
		take  bool
	}{
		{"deny, body stalls", stalled(deny), false},
		{"deny, body cut off", cut(deny), false},
		{"take, body stalls", stalled(http.StatusOK), true},
		{"take, body cut off", cut(http.StatusOK), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ingress atomic.Int64
			p, _, stop := startCountingSniffer(t, tc.sniff, func(w http.ResponseWriter, r *http.Request) {
				ingress.Add(1)
				w.WriteHeader(http.StatusOK)
			})
			defer stop()
			type result struct {
				handled bool
				denial  *Denial
				status  int
			}
			done := make(chan result, 1)
			go func() {
				rec := httptest.NewRecorder()
				h, d := p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
				done <- result{h, d, rec.Code}
			}()
			select {
			case r := <-done:
				if !r.handled {
					t.Fatal("the plugin's answer was dropped and the request went on upstream")
				}
				if tc.take {
					if r.denial != nil || ingress.Load() != 1 {
						t.Fatalf("a take must reach the ingress once, got denial=%v ingress=%d", r.denial, ingress.Load())
					}
				} else if r.denial == nil || r.status != http.StatusForbidden || ingress.Load() != 0 {
					t.Fatalf("a deny must be answered by Zoraxy, got denial=%v status=%d ingress=%d", r.denial, r.status, ingress.Load())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the request still waits for the rest of the answer")
			}
		})
	}
}

// Over a real HTTP/1 connection: a client that closes the connection while
// the plugin decides ends the sniff call long before the timeout, and nothing
// is forwarded. Go notices the close at once for a request without a body.
func TestSniffStopsWhenAnHTTP1ClientCloses(t *testing.T) {
	withSniffTimeout(t, 30*time.Second)
	p, s, stop := startCountingSniffer(t, hang, nil)
	defer stop()
	type result struct {
		handled bool
		took    time.Duration
	}
	done := make(chan result, 1)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h, _ := p.HandleDynamicRoute(w, r, "203.0.113.5")
		done <- result{h, time.Since(start)}
	}))
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	s.waitStarted(t)
	_ = conn.Close()
	select {
	case r := <-done:
		if !r.handled {
			t.Fatal("a request whose client left must not be forwarded")
		}
		if r.took > 5*time.Second {
			t.Fatalf("the closed connection was noticed only after %s", r.took)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the sniff call does not stop when the HTTP/1 client closes the connection")
	}
}

// wrappedTransport stands for a program that replaced http.DefaultTransport,
// e.g. to add tracing or a proxy. It is not an *http.Transport.
type wrappedTransport struct{ http.RoundTripper }

// A replaced http.DefaultTransport must carry the sniff calls, as it did when
// each call used a zero http.Client.
func TestSniffUsesAReplacedDefaultTransport(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	replaced := &wrappedTransport{RoundTripper: original}
	http.DefaultTransport = replaced
	got := sniffTransport()
	if got != http.RoundTripper(replaced) {
		t.Fatalf("sniff transport = %T, want the replaced http.DefaultTransport", got)
	}
}

// The stock transport keeps its settings and gets the larger idle pool.
func TestSniffTransportClonesTheStockTransport(t *testing.T) {
	rt := sniffTransport()
	got, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("sniff transport = %T, want *http.Transport", rt)
	}
	if got == http.DefaultTransport || got.MaxIdleConnsPerHost != 64 || got.Proxy == nil {
		t.Fatalf("want a clone with 64 idle connections per host and the stock proxy setting")
	}
}
