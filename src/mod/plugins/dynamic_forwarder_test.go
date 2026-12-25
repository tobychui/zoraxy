package plugins

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// startSniffPlugin runs a fake plugin sniff endpoint on 127.0.0.1 and returns a
// Plugin that points at it, plus a counter of how many times the ingress was hit.
func startSniffPlugin(t *testing.T, sniff http.HandlerFunc) (*Plugin, *int, func()) {
	t.Helper()
	ingressHits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/sniff/", sniff)
	mux.HandleFunc("/ingress/", func(w http.ResponseWriter, r *http.Request) {
		ingressHits++
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Ingress-Body-Len", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()

	p := &Plugin{
		Enabled:      true,
		AssignedPort: ln.Addr().(*net.TCPAddr).Port,
		Spec: &zoraxy_plugin.IntroSpect{
			ID:                    "org.example.sniffer",
			DynamicCaptureSniff:   "/sniff",
			DynamicCaptureIngress: "/ingress",
		},
	}
	_ = p.StartDynamicForwardRouter()
	return p, &ingressHits, func() { _ = srv.Close() }
}

func TestHandleDynamicRoute_DenyWithDefaultStatus(t *testing.T) {
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://example.com/admin?id=1%20OR%201=1", nil)
	handled, denial := p.HandleDynamicRoute(rec, req, "203.0.113.5")
	if !handled {
		t.Fatal("deny must count as handled so no other plugin or upstream sees the request")
	}
	if denial == nil || denial.Status != http.StatusForbidden || denial.Reason != "" {
		t.Fatalf("deny must be reported for logging with its status, got %+v", denial)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 by default, got %d", rec.Code)
	}
	if *ingressHits != 0 {
		t.Fatalf("denied request must not reach the plugin ingress, got %d hits", *ingressHits)
	}
}

func TestHandleDynamicRoute_DenyWithPluginStatus(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Zoraxy-Deny-Status", strconv.Itoa(http.StatusTooManyRequests))
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()

	rec := httptest.NewRecorder()
	p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected plugin-chosen 429, got %d", rec.Code)
	}
}

func TestHandleDynamicRoute_DenyIgnoresNonErrorStatus(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Zoraxy-Deny-Status", "200")
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()

	rec := httptest.NewRecorder()
	p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a deny must never turn into a success status, got %d", rec.Code)
	}
}

func TestHandleDynamicRoute_SkipStillFallsThrough(t *testing.T) {
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()

	rec := httptest.NewRecorder()
	if handled, denial := p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5"); handled || denial != nil {
		t.Fatal("skip must not count as handled")
	}
	if *ingressHits != 0 {
		t.Fatal("skipped request must not reach the plugin ingress")
	}
}

func TestSniffHandler_DenyHelperSetsHeaders(t *testing.T) {
	mux := http.NewServeMux()
	pr := zoraxy_plugin.NewPathRouter()
	pr.RegisterDynamicSniffHandler("/sniff", mux, func(dsfr *zoraxy_plugin.DynamicSniffForwardRequest) zoraxy_plugin.SniffResult {
		return dsfr.Deny(http.StatusNotAcceptable, "test rule 1")
	})

	payload := zoraxy_plugin.EncodeForwardRequestPayload(httptest.NewRequest("GET", "http://example.com/x", nil), "203.0.113.5")
	body, _ := json.Marshal(payload)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/sniff/", bytes.NewReader(body)))

	if rec.Code != int(zoraxy_plugin.ControlStatusCode_DENY) {
		t.Fatalf("expected %d, got %d", zoraxy_plugin.ControlStatusCode_DENY, rec.Code)
	}
	if rec.Header().Get("X-Zoraxy-Deny-Status") != "406" || rec.Header().Get("X-Zoraxy-Deny-Reason") != "test rule 1" {
		t.Fatalf("unexpected deny headers: %v", rec.Header())
	}
}

func TestHandleDynamicRoute_DenyReportsSanitisedReason(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Zoraxy-Deny-Status", "429")
		w.Header().Set("X-Zoraxy-Deny-Reason", "WAF: SQL injection (942100)")
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()

	_, denial := p.HandleDynamicRoute(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
	if denial == nil || denial.Status != http.StatusTooManyRequests || denial.Reason != "WAF-SQL-injection-942100" || denial.Plugin == "" || denial.Plugin != sanitizeDenyReason(p.Spec.ID) {
		t.Fatalf("unexpected denial %+v", denial)
	}
}

func TestSanitizeDenyReason(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"crowdsec-ban":           "crowdsec-ban",
		"line1\r\nline2 [x]":     "line1-line2-x",
		"  spaced  ":             "spaced",
		"\u00fcml\u00e4ut":       "ml-ut",
		strings.Repeat("a", 100): strings.Repeat("a", maxDenyReasonLen),
	} {
		if got := sanitizeDenyReason(in); got != want {
			t.Errorf("sanitizeDenyReason(%q) = %q, want %q", in, got, want)
		}
	}
}

func decodeSniff(t *testing.T, r *http.Request) zoraxy_plugin.DynamicSniffForwardRequest {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
	}
	var p zoraxy_plugin.DynamicSniffForwardRequest
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Error(err)
	}
	return p
}

func TestHandleDynamicRoute_BodyPrefixWithTheOneSniffCall(t *testing.T) {
	var calls []zoraxy_plugin.DynamicSniffForwardRequest
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, decodeSniff(t, r))
		w.WriteHeader(http.StatusOK)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 1

	body := strings.Repeat("0123456789", 200) // 2000 bytes, prefix is 1024
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "http://example.com/login", strings.NewReader(body))
	if handled, _ := p.HandleDynamicRoute(rec, req, "203.0.113.5"); !handled {
		t.Fatal("accept must be handled")
	}
	if len(calls) != 1 {
		t.Fatalf("expected exactly one sniff call, got %d", len(calls))
	}
	if !calls[0].BodyIncluded || len(calls[0].Body) != 1024 || string(calls[0].Body) != body[:1024] || !calls[0].BodyTruncated {
		t.Fatalf("want 1024-byte truncated prefix, got included=%v len=%d truncated=%v", calls[0].BodyIncluded, len(calls[0].Body), calls[0].BodyTruncated)
	}
	if *ingressHits != 1 || rec.Header().Get("X-Ingress-Body-Len") != "2000" {
		t.Fatalf("ingress must receive the complete original body once, hits=%d len=%s", *ingressHits, rec.Header().Get("X-Ingress-Body-Len"))
	}
}

func TestHandleDynamicRoute_BodyThenDeny(t *testing.T) {
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(string(decodeSniff(t, r).Body), "' OR 1=1") {
			w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
			return
		}
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "http://example.com/login", strings.NewReader("user=admin' OR 1=1--"))
	if handled, denial := p.HandleDynamicRoute(rec, req, "203.0.113.5"); !handled || denial == nil {
		t.Fatal("a deny based on the body must be handled and reported")
	}
	if rec.Code != http.StatusForbidden || *ingressHits != 0 {
		t.Fatalf("expected 403 and no ingress hit, got %d / %d", rec.Code, *ingressHits)
	}
}

func TestHandleDynamicRoute_BodyThenSkipKeepsBodyForUpstream(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 1

	body := strings.Repeat("x", 5000)
	req := httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader(body))
	if handled, _ := p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5"); handled {
		t.Fatal("skip must not be handled")
	}
	rest, err := io.ReadAll(req.Body)
	if err != nil || string(rest) != body {
		t.Fatalf("upstream must still read the full body after the prefix read, got %d bytes err=%v", len(rest), err)
	}
}

func TestHandleDynamicRoute_NoBodyUnlessDeclaredAndPresent(t *testing.T) {
	var calls []zoraxy_plugin.DynamicSniffForwardRequest
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, decodeSniff(t, r))
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()

	// Not declared: headers only, as before.
	req := httptest.NewRequest("POST", "http://example.com/login", strings.NewReader("user=a"))
	p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5")
	// Declared, but the request has no body.
	p.Spec.DynamicCaptureSniffBodyKB = 64
	p.HandleDynamicRoute(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
	if len(calls) != 2 || calls[0].BodyIncluded || calls[1].BodyIncluded {
		t.Fatalf("no body may be sent unless declared and present: %+v", calls)
	}
	if rest, _ := io.ReadAll(req.Body); string(rest) != "user=a" {
		t.Fatal("undeclared plugin must not touch the body")
	}
}

func TestSniffBodyLimit(t *testing.T) {
	for kb, want := range map[int]int{-5: 0, 0: 0, 1: 1024, 64: 65536, 128: 128 << 10, 129: 128 << 10, 1024: 128 << 10} {
		if got := sniffBodyLimit(kb); got != want {
			t.Errorf("sniffBodyLimit(%d) = %d, want %d", kb, got, want)
		}
	}
}

func TestHandleDynamicRoute_BodyPrefixAtTheLimitEdges(t *testing.T) {
	var got zoraxy_plugin.DynamicSniffForwardRequest
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got = decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 1
	for _, n := range []int{1, 1023, 1024, 1025, 2048} {
		for _, chunked := range []bool{false, true} {
			body := strings.Repeat("b", n)
			req := httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader(body))
			if chunked {
				req.ContentLength = -1 // what the server sets for Transfer-Encoding: chunked
			}
			if handled, _ := p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5"); handled {
				t.Fatalf("n=%d chunked=%v: skip must not be handled", n, chunked)
			}
			want := min(n, 1024)
			if !got.BodyIncluded || len(got.Body) != want || got.BodyTruncated != (n > 1024) {
				t.Fatalf("n=%d chunked=%v: got len=%d truncated=%v", n, chunked, len(got.Body), got.BodyTruncated)
			}
			if rest, err := io.ReadAll(req.Body); err != nil || string(rest) != body {
				t.Fatalf("n=%d chunked=%v: upstream got %d of %d bytes (err=%v)", n, chunked, len(rest), n, err)
			}
		}
	}
}

// failingBody yields some bytes and then the error of a client that broke off.
type failingBody struct{ sent bool }

func (f *failingBody) Read(b []byte) (int, error) {
	if !f.sent {
		f.sent = true
		return copy(b, "user=admin"), nil
	}
	return 0, io.ErrUnexpectedEOF
}
func (f *failingBody) Close() error { return nil }

func TestHandleDynamicRoute_AbortedUploadIsAnsweredNotForwarded(t *testing.T) {
	sniffed := 0
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		sniffed++
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "http://example.com/login", nil)
	req.Body, req.ContentLength = &failingBody{}, 5000
	if handled, denial := p.HandleDynamicRoute(rec, req, "203.0.113.5"); !handled || denial != nil {
		t.Fatalf("an aborted upload must be answered by Zoraxy, got handled=%v denial=%v", handled, denial)
	}
	if rec.Code != http.StatusBadRequest || sniffed != 0 || *ingressHits != 0 {
		t.Fatalf("want 400 without sniff or ingress, got %d / %d / %d", rec.Code, sniffed, *ingressHits)
	}
}

// shortBodyWaits makes the prefix read give up quickly for a test.
func shortBodyWaits(t *testing.T, idle, total time.Duration) {
	t.Helper()
	oldIdle, oldTotal := sniffBodyIdle, sniffBodyWait
	sniffBodyIdle, sniffBodyWait = idle, total
	t.Cleanup(func() { sniffBodyIdle, sniffBodyWait = oldIdle, oldTotal })
}

// A client that sends the start of a body and then waits for an answer
// (request streaming) must still get its sniff call. What arrived goes to the
// sniffer marked as truncated, so a pause cannot make an incomplete prefix look
// complete; the rest still reaches the upstream unchanged and in order.
func TestHandleDynamicRoute_PausedUploadIsSniffedAsTruncated(t *testing.T) {
	shortBodyWaits(t, 150*time.Millisecond, 5*time.Second)
	sniffed := make(chan zoraxy_plugin.DynamicSniffForwardRequest, 1)
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		sniffed <- decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented) // skip: the test reads the body itself
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64

	first, rest := strings.Repeat("a", 1024), strings.Repeat("b", 2048)
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	go func() { _, _ = pw.Write([]byte(first)) }() // then nothing until the test sends the rest
	req := httptest.NewRequest("POST", "http://example.com/stream", pr)
	req.ContentLength = -1
	done := make(chan bool, 1)
	go func() {
		handled, _ := p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5")
		done <- handled
	}()
	var got zoraxy_plugin.DynamicSniffForwardRequest
	select {
	case got = <-sniffed:
	case <-time.After(3 * time.Second):
		_, _ = pw.Write([]byte(rest)) // let the old code finish, then fail
		_ = pw.Close()
		<-done
		t.Fatal("3 s after the first 1 KiB the sniffer has not been called")
	}
	if !got.BodyIncluded || !got.BodyTruncated || string(got.Body) != first {
		t.Fatalf("want the 1024 bytes that arrived, marked truncated; got included=%v truncated=%v len=%d", got.BodyIncluded, got.BodyTruncated, len(got.Body))
	}
	if <-done {
		t.Fatal("skip must not be handled")
	}
	go func() { _, _ = pw.Write([]byte(rest)); _ = pw.Close() }()
	all, err := io.ReadAll(req.Body)
	if err != nil || string(all) != first+rest {
		t.Fatalf("upstream must read the whole body in order, got %d bytes err=%v", len(all), err)
	}
}

// A slow but steady upload is not cut short: every pause is below the idle
// limit, so the sniffer sees the whole (short) body as complete.
func TestHandleDynamicRoute_SteadySlowUploadKeepsTheFullPrefix(t *testing.T) {
	shortBodyWaits(t, 300*time.Millisecond, 5*time.Second)
	var got zoraxy_plugin.DynamicSniffForwardRequest
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got = decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 1

	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < 9; i++ { // 900 bytes, one piece every 50 ms
			_, _ = pw.Write([]byte(strings.Repeat(strconv.Itoa(i), 100)))
			time.Sleep(50 * time.Millisecond)
		}
		_ = pw.Close()
	}()
	req := httptest.NewRequest("POST", "http://example.com/upload", pr)
	req.ContentLength = -1
	p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5")
	if !got.BodyIncluded || got.BodyTruncated || len(got.Body) != 900 {
		t.Fatalf("want all 900 bytes, not truncated; got len=%d truncated=%v", len(got.Body), got.BodyTruncated)
	}
	if all, err := io.ReadAll(req.Body); err != nil || len(all) != 900 || string(all[:100]) != strings.Repeat("0", 100) {
		t.Fatalf("upstream must read the whole body, got %d bytes err=%v", len(all), err)
	}
}

// A client that trickles bytes just often enough to never pause long is cut
// off by the overall wait, also marked truncated.
func TestHandleDynamicRoute_TrickleStopsAtTheOverallWait(t *testing.T) {
	shortBodyWaits(t, 200*time.Millisecond, 600*time.Millisecond)
	sniffed := make(chan zoraxy_plugin.DynamicSniffForwardRequest, 1)
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		sniffed <- decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64

	pr, pw := io.Pipe()
	stopTrickle := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopTrickle:
				_ = pw.Close()
				return
			case <-time.After(50 * time.Millisecond):
				_, _ = pw.Write([]byte("0123456789"))
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "http://example.com/stream", pr).WithContext(ctx)
	req.ContentLength = -1
	handled := make(chan struct{})
	defer func() {
		// End the writer, the background read and the handler, as a server
		// would when the request is over.
		close(stopTrickle)
		_ = pr.Close()
		cancel()
		<-handled
	}()
	start := time.Now()
	go func() { p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5"); close(handled) }()
	select {
	case got := <-sniffed:
		if !got.BodyTruncated || len(got.Body) == 0 || len(got.Body) >= 64*1024 {
			t.Fatalf("want a partial prefix marked truncated, got len=%d truncated=%v", len(got.Body), got.BodyTruncated)
		}
		if waited := time.Since(start); waited > 2*time.Second {
			t.Fatalf("the overall wait must stop the prefix read, took %v", waited)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("sniffer not called while the client kept trickling")
	}
}

// A client that breaks off after the prefix read gave up reaches the upstream
// as the same error, after the bytes that did arrive.
func TestHandleDynamicRoute_ClientErrorAfterThePauseReachesTheUpstream(t *testing.T) {
	shortBodyWaits(t, 100*time.Millisecond, 5*time.Second)
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64

	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write([]byte("user=admin")) }()
	req := httptest.NewRequest("POST", "http://example.com/stream", pr)
	req.ContentLength = -1
	done := make(chan struct{})
	go func() { p.HandleDynamicRoute(httptest.NewRecorder(), req, "203.0.113.5"); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		pw.CloseWithError(io.ErrUnexpectedEOF)
		<-done
		t.Fatal("the prefix read must give up on a paused client")
	}
	pw.CloseWithError(io.ErrUnexpectedEOF)
	all, err := io.ReadAll(req.Body)
	if string(all) != "user=admin" || err != io.ErrUnexpectedEOF {
		t.Fatalf("want the 10 bytes and then the client's error, got %q err=%v", all, err)
	}
}

// pausedChunk is a chunked upload whose client sends the first 10 bytes and
// then waits.
const pausedChunk = "POST /stream HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\na\r\nfirst-part\r\n"

// frontConn starts a real HTTP/1 front server with handler h, opens a
// connection to it and sends raw, then nothing more.
func frontConn(t *testing.T, h http.HandlerFunc, raw string) (net.Conn, func()) {
	t.Helper()
	front := httptest.NewServer(h)
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		front.Close()
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, raw); err != nil {
		_ = conn.Close()
		front.Close()
		t.Fatal(err)
	}
	return conn, func() { _ = conn.Close(); front.Close() }
}

// pausedClient hands every request to plugin p and sends pausedChunk.
func pausedClient(t *testing.T, p *Plugin) (net.Conn, func()) {
	t.Helper()
	return frontConn(t, func(w http.ResponseWriter, r *http.Request) {
		if handled, _ := p.HandleDynamicRoute(w, r, "203.0.113.5"); !handled {
			w.WriteHeader(http.StatusTeapot)
		}
	}, pausedChunk)
}

// expectDenyAtOnce reads the answer to a client that sends nothing more: a 403
// within 3 s, and the connection closes after it, so the unread rest of the
// body can never be read as a next request.
func expectDenyAtOnce(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no answer to the paused client within 3 s: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !resp.Close {
		t.Fatalf("want 403 with Connection: close, got %d close=%v", resp.StatusCode, resp.Close)
	}
	if n, err := br.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("want the connection closed after the deny, got %d bytes err=%v", n, err)
	}
}

// Over a real connection: the client sends the first chunk and waits until
// the sniffer was called before it sends the rest. The request must be sniffed
// and then reach the ingress complete.
func TestHandleDynamicRoute_PausedUploadOverARealConnection(t *testing.T) {
	shortBodyWaits(t, 150*time.Millisecond, 5*time.Second)
	sniffed := make(chan bool, 1)
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got := decodeSniff(t, r)
		sniffed <- got.BodyTruncated && string(got.Body) == "first-part"
		w.WriteHeader(http.StatusOK) // accept: Zoraxy forwards to the ingress
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	conn, done := pausedClient(t, p)
	defer done()

	select {
	case ok := <-sniffed:
		if !ok {
			t.Fatal("the sniffer must get the 10 bytes that arrived, marked truncated")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("3 s after the first chunk the sniffer has not been called")
	}
	if _, err := io.WriteString(conn, "c\r\n-second-part\r\n0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Ingress-Body-Len") != "22" || *ingressHits != 1 {
		t.Fatalf("want the complete 22-byte body at the ingress once, got %d len=%s hits=%d", resp.StatusCode, resp.Header.Get("X-Ingress-Body-Len"), *ingressHits)
	}
}

// A plugin that denies a paused upload answers the client at once: the client
// that waits for an answer must not have to send more before it gets the 403.
func TestHandleDynamicRoute_DenyOfAPausedUploadIsAnsweredAtOnce(t *testing.T) {
	shortBodyWaits(t, 150*time.Millisecond, 5*time.Second)
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		decodeSniff(t, r)
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	conn, done := pausedClient(t, p)
	defer done()

	expectDenyAtOnce(t, conn)
	if *ingressHits != 0 {
		t.Fatalf("a denied request must not reach the ingress, got %d hits", *ingressHits)
	}
}

// The same when the client pauses only after the full prefix arrived (here
// with a declared Content-Length): the deny must not wait for the rest.
func TestHandleDynamicRoute_DenyAfterAFullPrefixDoesNotWaitForTheRest(t *testing.T) {
	shortBodyWaits(t, 150*time.Millisecond, 5*time.Second)
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		if got := decodeSniff(t, r); !got.BodyTruncated || len(got.Body) != 1024 {
			t.Errorf("want the 1024-byte prefix marked truncated, got len=%d truncated=%v", len(got.Body), got.BodyTruncated)
		}
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 1
	conn, done := frontConn(t, func(w http.ResponseWriter, r *http.Request) {
		if handled, _ := p.HandleDynamicRoute(w, r, "203.0.113.5"); !handled {
			w.WriteHeader(http.StatusTeapot)
		}
	}, "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5000\r\n\r\n"+strings.Repeat("a", 2000))
	defer done()

	expectDenyAtOnce(t, conn)
	if *ingressHits != 0 {
		t.Fatalf("a denied request must not reach the ingress, got %d hits", *ingressHits)
	}
}

// With two plugins on a route, the first reads the prefix of a paused upload
// and skips; the second has no body prefix and denies. Its deny must reach the
// client at once, although its own call read nothing.
func TestHandleDynamicRoute_DenyByALaterPluginAfterAPausedPrefixRead(t *testing.T) {
	shortBodyWaits(t, 150*time.Millisecond, 5*time.Second)
	first, firstIngress, stopFirst := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented) // skip
	})
	defer stopFirst()
	first.Spec.DynamicCaptureSniffBodyKB = 64
	second, secondIngress, stopSecond := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		decodeSniff(t, r)
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stopSecond()
	conn, done := frontConn(t, func(w http.ResponseWriter, r *http.Request) {
		for _, p := range []*Plugin{first, second} { // as PluginManager.HandleRoute does
			if handled, _ := p.HandleDynamicRoute(w, r, "203.0.113.5"); handled {
				return
			}
		}
		w.WriteHeader(http.StatusTeapot)
	}, pausedChunk)
	defer done()

	expectDenyAtOnce(t, conn)
	if *firstIngress+*secondIngress != 0 {
		t.Fatalf("a denied request must not reach an ingress, got %d+%d hits", *firstIngress, *secondIngress)
	}
}
