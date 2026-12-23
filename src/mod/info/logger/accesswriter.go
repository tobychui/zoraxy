package logger

import (
	"bufio"
	"net"
	"net/http"
)

// trackedWriter records the status code and the number of body bytes of a response
type trackedWriter struct {
	http.ResponseWriter
	request *trackedRequest
	noBody  bool // Response to a HEAD request, the server drops the body
}

// hijackableWriter is a trackedWriter for connections that can be taken over.
// HTTP/2 and HTTP/3 cannot, and handlers check for http.Hijacker to find out.
type hijackableWriter struct {
	*trackedWriter
}

func newTrackedWriter(w http.ResponseWriter, t *trackedRequest, noBody bool) http.ResponseWriter {
	tracked := &trackedWriter{ResponseWriter: w, request: t, noBody: noBody}
	if _, ok := w.(http.Hijacker); ok {
		return &hijackableWriter{tracked}
	}
	return tracked
}

// Unwrap is used by http.ResponseController
func (w *trackedWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *trackedWriter) WriteHeader(statusCode int) {
	// Informational responses such as 103 Early Hints are followed by the real one
	if statusCode >= 200 || statusCode == http.StatusSwitchingProtocols {
		w.request.status.CompareAndSwap(0, int32(statusCode))
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *trackedWriter) Write(p []byte) (int, error) {
	w.request.status.CompareAndSwap(0, http.StatusOK)
	n, err := w.ResponseWriter.Write(p)
	if !w.noBody {
		w.request.bytes.Add(int64(n))
	}
	return n, err
}

// Flush implements http.Flusher
func (w *trackedWriter) Flush() {
	_ = w.FlushError()
}

// FlushError is used by http.ResponseController
func (w *trackedWriter) FlushError() error {
	w.request.status.CompareAndSwap(0, http.StatusOK)
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Hijack implements http.Hijacker
func (w *hijackableWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buf, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &trackedConn{Conn: conn, request: w.request}, buf, nil
}

// trackedConn counts the bytes sent on a hijacked connection
type trackedConn struct {
	net.Conn
	request *trackedRequest
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.request.bytes.Add(int64(n))
	return n, err
}
