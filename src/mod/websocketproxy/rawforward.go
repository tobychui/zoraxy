package websocketproxy

/*
	rawforward.go

	Raw byte forwarding mode of the WebSocket proxy. The proxy only takes part
	in the HTTP handshake. Once the backend switches protocols, bytes are copied
	between the two connections without being parsed, so frames reach the other
	side exactly as they were sent (fragmentation, ping / pong and extensions
	included). This is for backends that cannot handle the re-framing done by
	the default message mode, e.g. ones that reject continuation frames.
*/

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// rawHandshakeTimeout matches the handshake timeout of websocket.DefaultDialer
const rawHandshakeTimeout = 45 * time.Second

// Handshake headers that are passed end to end in raw mode, so the client and the
// backend negotiate subprotocols and extensions with each other
var rawHandshakeHeaders = []string{
	"Sec-WebSocket-Key",
	"Sec-WebSocket-Version",
	"Sec-WebSocket-Protocol",
	"Sec-WebSocket-Extensions",
}

// Certificate validation is a property of the transport, hence one for each case
var (
	rawTransport           = newRawTransport(nil)
	rawTransportSkipVerify = newRawTransport(&tls.Config{InsecureSkipVerify: true})
)

// newRawTransport returns a HTTP/1.1 transport used only for upgrade handshakes
func newRawTransport(tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: rawHandshakeTimeout}).DialContext,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   rawHandshakeTimeout,
		ResponseHeaderTimeout: rawHandshakeTimeout,
		DisableKeepAlives:     true,
		DisableCompression:    true,
	}
}

// serveRawForward proxies the handshake to backendURL and then tunnels the connection.
// requestHeader holds the headers prepared by ServeHTTP for the backend.
func (w *WebsocketProxy) serveRawForward(rw http.ResponseWriter, req *http.Request, backendURL *url.URL, requestHeader http.Header) {
	// In message mode these checks are done by websocket.Upgrader
	if req.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(req) || req.Header.Get("Sec-WebSocket-Key") == "" {
		http.Error(rw, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if !w.originAllowed(req) {
		http.Error(rw, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	outURL := *backendURL
	switch outURL.Scheme {
	case "ws":
		outURL.Scheme = "http"
	case "wss":
		outURL.Scheme = "https"
	}

	outReq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, outURL.String(), nil)
	if err != nil {
		w.Println("Invalid websocket backend url "+backendURL.String(), err)
		http.Error(rw, "internal server error (code: 2)", http.StatusInternalServerError)
		return
	}

	header := requestHeader.Clone()
	if host := header.Get("Host"); host != "" {
		outReq.Host = host
		header.Del("Host")
	}
	for _, name := range rawHandshakeHeaders {
		header.Del(name)
		if values := req.Header.Values(name); len(values) > 0 {
			// Assigned directly to keep the spelling used by RFC 6455
			header[name] = values
		}
	}
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
	outReq.Header = header

	transport := rawTransport
	if w.Options.SkipTLSValidation {
		transport = rawTransportSkipVerify
	}

	res, err := transport.RoundTrip(outReq)
	if err != nil {
		w.Println("Couldn't dial to remote backend url "+backendURL.String(), err)
		http.Error(rw, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}

	if res.StatusCode != http.StatusSwitchingProtocols {
		// Handshake refused, relay the answer so the client can handle redirects, authentication etc.
		if err := copyResponse(rw, res); err != nil {
			w.Println("Couldn't write response after failed remote backend handshake to "+backendURL.String(), err)
		}
		return
	}

	// For a 101 response the transport hands us the raw backend connection
	backendConn, ok := res.Body.(io.ReadWriteCloser)
	if !ok || !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") {
		if err := res.Body.Close(); err != nil {
			w.Println("Couldn't close backend response body", err)
		}
		w.Println("Invalid handshake response from "+backendURL.String(), errors.New("backend did not switch to websocket"))
		http.Error(rw, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	defer func() {
		if err := backendConn.Close(); err != nil {
			w.Println("Couldn't close backend connection", err)
		}
	}()

	// Hijacking also clears the deadlines set by the HTTP server
	clientConn, clientBuf, err := http.NewResponseController(rw).Hijack()
	if err != nil {
		w.Println("Couldn't upgrade incoming request", err)
		http.Error(rw, "internal server error (code: 3)", http.StatusInternalServerError)
		return
	}
	defer func() {
		if err := clientConn.Close(); err != nil {
			w.Println("Couldn't close client connection", err)
		}
	}()

	// Relay the backend handshake response, it holds the Sec-WebSocket-Accept the client expects
	if _, err := clientBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n"); err != nil {
		w.Println("Couldn't write handshake response to client", err)
	}
	if err := res.Header.Write(clientBuf); err != nil {
		w.Println("Couldn't write handshake response headers to client", err)
	}
	if _, err := clientBuf.WriteString("\r\n"); err != nil {
		w.Println("Couldn't write handshake response to client", err)
	}
	if err := clientBuf.Flush(); err != nil {
		w.Println("Couldn't write handshake response to client", err)
		return
	}

	// Bytes the client sent early are already buffered, forward those first
	fromClient := io.MultiReader(io.LimitReader(clientBuf, int64(clientBuf.Reader.Buffered())), clientConn)

	if err := w.tunnel(clientConn, fromClient, backendConn); err != nil && w.Verbal {
		log.Printf("websocketproxy: Error when forwarding raw bytes: %v", err)
	}
}

// originAllowed applies the origin policy websocket.Upgrader applies in message mode
func (w *WebsocketProxy) originAllowed(req *http.Request) bool {
	if w.Options.SkipOriginCheck {
		return true
	}
	if w.Upgrader != nil && w.Upgrader.CheckOrigin != nil {
		return w.Upgrader.CheckOrigin(req)
	}
	origin := req.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return equalASCIIFold(u.Host, req.Host)
}

// equalASCIIFold compares two strings ignoring the case of ASCII letters only
func equalASCIIFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	lower := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// tunnel copies bytes in both directions until either side closes. If the proxy
// has a connection timeout, it also closes both sides when that runs out. With
// refresh on activity, any byte from either side restarts it. The caller closes
// the connections.
func (w *WebsocketProxy) tunnel(clientConn net.Conn, fromClient io.Reader, backendConn io.ReadWriteCloser) error {
	// A timer instead of connection deadlines, as the backend connection has none to set
	var timer *time.Timer
	timeout := w.connectionTimeout()
	if w.hasConnectionTimeout() {
		timer = time.AfterFunc(timeout, func() {
			if err := clientConn.Close(); err != nil {
				w.Println("Couldn't close client connection", err)
			}
			if err := backendConn.Close(); err != nil {
				w.Println("Couldn't close backend connection", err)
			}
		})
		defer timer.Stop()
	}

	errc := make(chan error, 2)
	forward := func(dst io.Writer, src io.Reader) {
		if w.Options.EnableTimeoutRefreshOnActivity {
			src = &activityReader{src: src, timer: timer, timeout: timeout}
		}
		_, err := io.Copy(dst, src)
		errc <- err
	}

	go forward(backendConn, fromClient)
	go forward(clientConn, backendConn)

	// Either direction ending tears down the tunnel, closing unblocks the other one
	return <-errc
}

// activityReader restarts the timeout every time data is read
type activityReader struct {
	src     io.Reader
	timer   *time.Timer
	timeout time.Duration
}

func (r *activityReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		r.timer.Reset(r.timeout)
	}
	return n, err
}
