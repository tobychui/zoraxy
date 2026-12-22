package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// StartDynamicForwardRouter create and start a dynamic forward router for
// this plugin
func (p *Plugin) StartDynamicForwardRouter() error {
	// Create a new dpcore object to forward the traffic to the plugin
	targetURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(p.AssignedPort) + p.Spec.DynamicCaptureIngress)
	if err != nil {
		fmt.Println("Failed to parse target URL: "+targetURL.String(), err)
		return err
	}
	thisRouter := dpcore.NewDynamicProxyCore(targetURL, "", &dpcore.DpcoreOptions{})
	p.dynamicRouteProxy = thisRouter
	return nil
}

// StopDynamicForwardRouter stops the dynamic forward router for this plugin
func (p *Plugin) StopDynamicForwardRouter() {
	if p.dynamicRouteProxy != nil {
		p.dynamicRouteProxy = nil
	}
}

// AcceptDynamicRoute returns whether this plugin accepts dynamic route
func (p *Plugin) AcceptDynamicRoute() bool {
	return p.Spec.DynamicCaptureSniff != "" && p.Spec.DynamicCaptureIngress != ""
}

// Denial is a request a dynamic capture sniffer rejected (286). Zoraxy has
// already answered the client; the router only records it in the log.
type Denial struct {
	Status int
	Plugin string // ID of the plugin that denied the request, as a short token
	Reason string // short token from X-Zoraxy-Deny-Reason, may be empty
}

// maxDenyReasonLen caps the plugin-chosen reason that ends up in the access log.
const maxDenyReasonLen = 64

// sanitizeDenyReason turns the plugin's reason into a short single-line token:
// letters, digits, '.', '_' and '-' are kept, every other run becomes one '-'.
func sanitizeDenyReason(reason string) string {
	var b strings.Builder
	dash := false
	for _, c := range reason {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if ok {
			b.WriteRune(c)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= maxDenyReasonLen {
			break
		}
	}
	out := b.String()
	if len(out) > maxDenyReasonLen {
		out = out[:maxDenyReasonLen]
	}
	return strings.TrimRight(out, "-")
}

// HandleDynamicRoute asks the plugin's sniff endpoint about the request.
// handled is true when the plugin took the request or denied it; denial is
// set only for a deny, so the caller can log it.
func (p *Plugin) HandleDynamicRoute(w http.ResponseWriter, r *http.Request, clientIP string) (handled bool, denial *Denial) {
	// Make sure p.Spec.DynamicCaptureSniff and p.Spec.DynamicCaptureIngress are not empty and start with /
	if !p.AcceptDynamicRoute() {
		return false, nil
	}

	// Make sure the paths start with / and do not end with /
	sniffPath := capturePath(p.Spec.DynamicCaptureSniff)
	ingressPath := capturePath(p.Spec.DynamicCaptureIngress)

	// Send the request to the sniff endpoint
	sniffURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(p.AssignedPort) + sniffPath + "/")
	if err != nil {
		// Error when parsing the sniff URL, let the next plugin handle the request
		return false, nil
	}

	// Create an instance of CustomRequest with the original request's data
	forwardReq := zoraxy_plugin.EncodeForwardRequestPayload(r, clientIP)

	// A plugin that declared dynamic_capture_sniff_body_kb gets a bounded
	// prefix of the request body with its one sniff call.
	if limit := sniffBodyLimit(p.Spec.DynamicCaptureSniffBodyKB); limit > 0 && requestHasBody(r) {
		if err := attachSniffBody(r, &forwardReq, limit); err != nil {
			// The client broke off the upload or the request was cancelled.
			// The request cannot complete, and forwarding the part read so
			// far would skip the sniffer.
			stopReadingBody(w, r)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return true, nil
		}
	}

	// Encode the custom request object into JSON
	jsonData, err := json.Marshal(forwardReq)
	if err != nil {
		// Error when encoding the request, let the next plugin handle the request
		return false, nil
	}

	// Generate a unique request ID
	uniqueRequestID := uuid.New().String()

	resp, err := sniff(r, sniffURL.String(), jsonData, uniqueRequestID)
	if err != nil {
		if r.Context().Err() != nil {
			// The client left while the plugin was deciding: nothing to
			// forward. Go's HTTP/1 server notices a closed connection only
			// once the request body has been read, so a request whose body
			// is still unread ends here like any other failed call.
			return true, nil
		}
		// Plugin not reachable or too slow, let the next plugin handle the request
		return false, nil
	}

	if resp.StatusCode == int(zoraxy_plugin.ControlStatusCode_DENY) {
		// Plugin asked Zoraxy to reject this request. Answer the client directly
		// and do not forward the request anywhere.
		status := http.StatusForbidden
		if v, err := strconv.Atoi(resp.Header.Get("X-Zoraxy-Deny-Status")); err == nil && v >= 400 && v <= 599 {
			status = v
		}
		stopReadingBody(w, r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(http.StatusText(status)))
		return true, &Denial{Status: status, Plugin: sanitizeDenyReason(p.Spec.ID), Reason: sanitizeDenyReason(resp.Header.Get("X-Zoraxy-Deny-Reason"))}
	}

	if resp.StatusCode != http.StatusOK {
		// Sniff endpoint did not return OK, let the next plugin handle the request
		return false, nil
	}

	_, _ = p.dynamicRouteProxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{
		UseTLS:       false,
		OriginalHost: r.Host,
		ProxyDomain:  "127.0.0.1:" + strconv.Itoa(p.AssignedPort),
		NoCache:      true,
		PathPrefix:   ingressPath,
		AllowUpgrade: true,
		UpstreamHeaders: [][]string{
			{"X-Zoraxy-RequestID", uniqueRequestID},
		},
	})
	return true, nil
}

// sniffBodyMaxKB caps the body prefix a plugin can ask for. For every request
// with a body on the plugin's routes, Zoraxy reads the prefix into memory before
// anything is forwarded, holds it until the body has been passed on and sends
// it again base64-encoded in the sniff payload. The cap bounds that memory and
// the wait before forwarding, whatever a plugin declares.
const sniffBodyMaxKB = 128

// sniffBodyLimit turns the declared KiB into bytes: 0 for none, at most 128 KiB.
func sniffBodyLimit(kb int) int {
	if kb <= 0 {
		return 0
	}
	if kb > sniffBodyMaxKB {
		kb = sniffBodyMaxKB
	}
	return kb * 1024
}

// requestHasBody reports whether the request carries a body (known length or chunked).
func requestHasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// stopReadingBody lets an answer that does not pass the request body on reach
// the client at once. On HTTP/1, net/http writes an answer only after it could
// take the request body: a read that waits for a paused client (started for
// this plugin or an earlier one on the route) holds it, and the server itself
// first reads up to 256 KiB of the unread rest. Both wait for the client. A
// read deadline long past ends them; the connection then closes after the
// answer, so the unread rest is never parsed as a next request. HTTP/2 writes
// the answer without waiting for the body and keeps its connection.
// SetReadDeadline fails only for a ResponseWriter without it (a wrapper with
// no Unwrap); Connection: close still holds then.
func stopReadingBody(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 1 || !requestHasBody(r) {
		return
	}
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Unix(1, 0))
}

// sniffBodyIdle and sniffBodyWait bound how long the prefix read waits for the
// client: it stops once the client has sent nothing for sniffBodyIdle, and
// after sniffBodyWait in total. Without them, a client that sends the start of
// a body and waits for an answer (request streaming) would hold its request in
// front of the sniff call forever. What arrived by then goes to the sniffer
// marked as truncated, like a body longer than the prefix: a pause must not
// make an incomplete prefix look complete, or it would carry the rest past an
// inspecting plugin. A slow but steady upload still delivers the full prefix
// if it arrives within sniffBodyWait (128 KiB needs about 4.4 KB/s).
var (
	sniffBodyIdle = 2 * time.Second
	sniffBodyWait = 30 * time.Second
)

// attachSniffBody reads at most limit bytes of the request body into the
// sniff payload and puts them back in front of the remaining body, so the
// upstream (or the plugin ingress) still sees the complete, unchanged request.
func attachSniffBody(r *http.Request, payload *zoraxy_plugin.DynamicSniffForwardRequest, limit int) error {
	original := r.Body
	// One byte more than the limit tells whether the body is longer.
	prefix := startPrefixRead(r.Context(), original, limit+1)
	buf, complete, err := prefix.collect(r.Context(), sniffBodyIdle, sniffBodyWait)
	if err != nil {
		return err
	}
	rest := io.Reader(original)
	if !complete {
		// The background read goes on; what it gets comes before the rest.
		rest = prefix
	}
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), rest), Closer: original}
	payload.BodyIncluded = true
	if len(buf) > limit {
		buf = buf[:limit]
		complete = false
	}
	payload.BodyTruncated = !complete
	payload.Body = buf
	return nil
}

// prefixRead reads up to n bytes of a body in the background, so waiting for
// them can stop on a pause while the read itself goes on and nothing is lost.
type prefixRead struct {
	src    io.Reader
	ctx    context.Context
	chunks chan []byte // what the background read got, in order; closed when it stops
	err    error       // why it stopped, nil after n bytes; set before chunks is closed
	cur    []byte      // rest of the chunk being replayed
	done   bool        // chunks is drained: the body itself follows
}

func startPrefixRead(ctx context.Context, src io.Reader, n int) *prefixRead {
	p := &prefixRead{src: src, ctx: ctx, chunks: make(chan []byte)}
	go func() {
		defer close(p.chunks)
		for n > 0 {
			b := make([]byte, min(n, 32<<10))
			k, err := src.Read(b)
			if k > 0 {
				select {
				case p.chunks <- b[:k]:
				case <-ctx.Done(): // the request is over, nobody reads this any more
					p.err = ctx.Err()
					return
				}
				n -= k
			}
			if err != nil {
				p.err = err
				return
			}
		}
	}()
	return p
}

// collect waits for the background read until it stops, the client pauses for
// idle, or total has passed. complete reports that the read stopped by itself
// (n bytes or the end of the body), so buf is all of the body up to n bytes.
func (p *prefixRead) collect(ctx context.Context, idle, total time.Duration) (buf []byte, complete bool, err error) {
	deadline := time.Now().Add(total)
	for {
		wait := min(idle, time.Until(deadline))
		if wait <= 0 {
			return buf, false, nil
		}
		pause := time.NewTimer(wait)
		select {
		case b, ok := <-p.chunks:
			pause.Stop()
			if !ok {
				p.done = true
				if p.err != nil && p.err != io.EOF {
					return nil, false, p.err // the client broke off the upload
				}
				return buf, true, nil
			}
			buf = append(buf, b...)
		case <-pause.C:
			return buf, false, nil
		case <-ctx.Done():
			pause.Stop()
			return nil, false, ctx.Err()
		}
	}
}

// Read replays what the background read gets after collect stopped waiting,
// then continues with the body itself once that read has ended.
func (p *prefixRead) Read(b []byte) (int, error) {
	for !p.done {
		if len(p.cur) > 0 {
			n := copy(b, p.cur)
			p.cur = p.cur[n:]
			return n, nil
		}
		select {
		case c, ok := <-p.chunks:
			if !ok {
				p.done = true
				if p.err != nil {
					return 0, p.err // the end of the body or the client's error
				}
				break // n bytes read: the rest of the body follows directly
			}
			p.cur = c
		case <-p.ctx.Done():
			return 0, p.ctx.Err()
		}
	}
	if p.err != nil {
		return 0, p.err
	}
	return p.src.Read(b)
}

type replayBody struct {
	io.Reader
	io.Closer
}

// sniffTimeout bounds one sniff call, the same limit Zoraxy gives a plugin
// to stop. A plugin that does not answer in time is skipped like a plugin
// that is not running, so a hung plugin cannot hold every request on its routes.
var sniffTimeout = 3 * time.Second

// sniffClient is shared by all sniff calls and built on the first one, so a
// program that replaces http.DefaultTransport before that is still honoured.
// It is http.DefaultTransport with a larger idle pool: the default keeps two
// idle connections per plugin, so a busy route opened a new connection for
// about every second request.
var (
	sniffClientOnce sync.Once
	sniffClientInst *http.Client
)

func sniffClient() *http.Client {
	sniffClientOnce.Do(func() { sniffClientInst = &http.Client{Transport: sniffTransport()} })
	return sniffClientInst
}

func sniffTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		// http.DefaultTransport was replaced, e.g. by a wrapper: use it as is,
		// like a zero http.Client would, only without the larger idle pool.
		return http.DefaultTransport
	}
	t := base.Clone()
	t.MaxIdleConnsPerHost = 64
	t.MaxIdleConns = 0 // no total limit: each plugin's pool is bounded above
	return t
}

// sniff sends one sniff call and finishes it before the request goes on: a
// short answer of known length is read so the connection goes back to the
// pool, any other answer is closed. A long ingress response or an upgraded
// connection then never holds the sniff connection. The returned response
// carries status and headers; its body is closed.
func sniff(r *http.Request, sniffURL string, payload []byte, requestID string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(r.Context(), sniffTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", sniffURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Zoraxy-RequestID", requestID)
	resp, err := sniffClient().Do(req)
	if err != nil {
		return nil, err
	}
	// The status and headers are the plugin's answer. The rest of a short
	// answer of known length is read only so the connection can be reused:
	// if it does not arrive in time, the answer stands and the connection is
	// dropped. Any other body is closed unread, so an answer body without a
	// length cannot delay the request.
	if resp.ContentLength >= 0 && resp.ContentLength <= sniffDrainMax {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	_ = resp.Body.Close()
	return resp, nil
}

// sniffDrainMax is the largest sniff answer body read to keep the connection.
const sniffDrainMax = 4 << 10

// capturePath gives a capture path with a leading and without a trailing
// slash. It does not write back to p.Spec: requests are handled in parallel.
func capturePath(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return strings.TrimSuffix(path, "/")
}
