package dpcore

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
)

/*
	Connection pinning

	Connection-oriented authentication schemes (NTLM, and Negotiate when it
	falls back to NTLM) authenticate the TCP connection instead of the single
	request: the multi-step handshake must stay on one upstream connection, and
	the upstream keeps treating that connection as authenticated afterwards.

	The shared pooled transport breaks both properties. It may send each
	handshake step over a different upstream connection, and it may hand an
	already authenticated upstream connection to another client.

	With pinning, every client connection gets its own upstream connection that
	no other client can use and that is closed together with the client
	connection.
*/

type connPinContextKey struct{}

// connPins holds the upstream transports pinned to one client connection,
// one per ReverseProxy (upstream) the client has talked to.
type connPins struct {
	mu         sync.Mutex
	transports map[*ReverseProxy]*http.Transport
	upstreams  map[*pinnedConn]struct{} // open upstream connections dialed for this client connection
	closed     bool
}

// pinnedConn is an upstream connection that is forgotten by its connPins
// once it is closed. An upstream may close its connection at any time, and
// the transport then dials a new one for the same client connection.
type pinnedConn struct {
	net.Conn
	pins *connPins
}

func (uc *pinnedConn) Close() error {
	uc.pins.mu.Lock()
	delete(uc.pins.upstreams, uc)
	uc.pins.mu.Unlock()
	return uc.Conn.Close()
}

// close ends the pinning of a client connection and closes its upstream
// connections, idle or not. Transports requested afterwards are not pinned
// anymore.
//
// A hijacked client connection belongs to the handler that hijacked it,
// together with the upstream connection of that request: a protocol upgrade
// turns the two into a tunnel. That one is left to the handler. Every other
// upstream connection is idle at that point, as a HTTP/1.x client connection
// serves one request at a time.
func (c *connPins) close(hijacked bool) {
	c.mu.Lock()
	c.closed = true
	transports, upstreams := c.transports, c.upstreams
	c.transports, c.upstreams = nil, nil
	c.mu.Unlock()

	if hijacked {
		for _, tr := range transports {
			tr.CloseIdleConnections()
		}
		return
	}
	for uc := range upstreams {
		_ = uc.Close()
	}
}

// track remembers an upstream connection so that close can tear it down.
// A connection dialed after close is closed right away.
func (c *connPins) track(uc net.Conn) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = uc.Close()
		return nil, net.ErrClosed
	}
	pinned := &pinnedConn{Conn: uc, pins: c}
	if c.upstreams == nil {
		c.upstreams = make(map[*pinnedConn]struct{})
	}
	c.upstreams[pinned] = struct{}{}
	return pinned, nil
}

// trackDial wraps a dial function so that its connections are tracked.
func (c *connPins) trackDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		uc, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return c.track(uc)
	}
}

// ConnPinTracker ties pinned upstream connections to the lifetime of the
// client connections of a http.Server. Set its two methods as the server's
// ConnContext and ConnState hooks; one tracker can serve several servers.
// The zero value is ready to use.
type ConnPinTracker struct {
	conns sync.Map // net.Conn -> *connPins
}

// ConnContext is a http.Server.ConnContext hook.
func (t *ConnPinTracker) ConnContext(ctx context.Context, c net.Conn) context.Context {
	pins := &connPins{}
	t.conns.Store(c, pins)
	return context.WithValue(ctx, connPinContextKey{}, pins)
}

// ConnState is a http.Server.ConnState hook.
func (t *ConnPinTracker) ConnState(c net.Conn, state http.ConnState) {
	if state != http.StateClosed && state != http.StateHijacked {
		return
	}
	if pins, ok := t.conns.LoadAndDelete(c); ok {
		pins.(*connPins).close(state == http.StateHijacked)
	}
}

// pinnedTransport returns the transport pinned to the client connection of
// req, creating it on first use. It returns nil when the request cannot be
// pinned, in which case the caller must reject the request instead of using
// the shared transport:
//   - the server has no ConnPinTracker installed (e.g. HTTP/3)
//   - the request arrived over HTTP/2, where one client connection carries
//     concurrent requests and connection-oriented authentication is not
//     defined anyway
//
// sniHost is only used when the transport is created, see useRequestHostAsSNI.
func (p *ReverseProxy) pinnedTransport(req *http.Request, sniHost string) http.RoundTripper {
	if req.ProtoMajor != 1 {
		return nil
	}
	pins, ok := req.Context().Value(connPinContextKey{}).(*connPins)
	if !ok {
		return nil
	}
	base, ok := p.Transport.(*http.Transport)
	if !ok {
		return nil
	}

	pins.mu.Lock()
	defer pins.mu.Unlock()
	if pins.closed {
		return nil
	}
	if tr, ok := pins.transports[p]; ok {
		return tr
	}

	tr := base.Clone()
	// Exactly one upstream connection, kept open for as long as the client
	// connection lives. A HTTP/1.x client connection serves one request at a
	// time, so this does not limit throughput.
	tr.MaxConnsPerHost = 1
	tr.MaxIdleConns = 1
	tr.MaxIdleConnsPerHost = 1
	tr.IdleConnTimeout = 0
	tr.DisableKeepAlives = false
	// HTTP/2 multiplexes requests, so connection-oriented authentication
	// only works over HTTP/1.1
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	tr.Protocols = protocols
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)

	// The TLS config of the base transport already lists "h2" once HTTP/2 has
	// been set up on it. Offering it would let the upstream pick HTTP/2 on a
	// connection this transport speaks HTTP/1.1 on.
	cfg := &tls.Config{}
	if tr.TLSClientConfig != nil {
		cfg = tr.TLSClientConfig.Clone()
	}
	cfg.NextProtos = []string{"http/1.1"}
	if p.useRequestHostAsSNI {
		if serverName := sniServerName(sniHost); serverName != "" {
			cfg.ServerName = serverName
		}
	}
	tr.TLSClientConfig = cfg

	// Track the upstream connections so they can be closed with the client
	// connection, see connPins.close
	if tr.DialTLSContext != nil {
		tr.DialTLSContext = pins.trackDial(tr.DialTLSContext)
	}
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = pins.trackDial(dial)

	if pins.transports == nil {
		pins.transports = make(map[*ReverseProxy]*http.Transport)
	}
	pins.transports[p] = tr
	return tr
}
