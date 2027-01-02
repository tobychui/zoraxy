package dpcore

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy/domainsniff"
	"imuslab.com/zoraxy/mod/dynamicproxy/permissionpolicy"
	"imuslab.com/zoraxy/mod/netutils"
)

// Tunnel settings for generic HTTP protocol upgrades, see upgrade.go
const (
	upgradeTunnelTimeout           = 300 * time.Second // Deadline of an upgraded connection tunnel
	upgradeTunnelRefreshOnActivity = true              // Treat the deadline as an idle timeout instead of a hard limit
)

// ReverseProxy is an HTTP Handler that takes an incoming request and
// sends it to another server, proxying the response back to the
// client, support http, also support https tunnel using http.hijacker
type ReverseProxy struct {
	// Set the timeout of the proxy server, default is 5 minutes
	Timeout time.Duration

	// Director must be a function which modifies
	// the request into a new request to be sent
	// using Transport. Its response is then copied
	// back to the original client unmodified.
	// Director must not access the provided Request
	// after returning.
	Director func(*http.Request)

	// The transport used to perform proxy requests.
	// default is http.DefaultTransport.
	Transport http.RoundTripper

	// FlushInterval specifies the flush interval
	// to flush to the client while copying the
	// response body. If zero, no periodic flushing is done.
	FlushInterval time.Duration

	// ErrorLog specifies an optional logger for errors
	// that occur when attempting to proxy the request.
	// If nil, logging goes to os.Stderr via the log package's
	// standard logger.
	ErrorLog *log.Logger

	// ModifyResponse is an optional function that
	// modifies the Response from the backend.
	// If it returns an error, the proxy returns a StatusBadGateway error.
	ModifyResponse func(*http.Response) error

	// Prepender is an optional prepend text for URL rewrite
	Prepender string

	Verbal bool

	// useRequestHostAsSNI tells ProxyHTTP to derive the upstream TLS SNI from the
	// request host on a per-request basis instead of relying on the shared
	// transport's fixed ServerName. It is enabled when the upstream is addressed
	// by IP, where a fixed ServerName would be an IP literal that Go omits from
	// the TLS ClientHello (crypto/tls, per RFC 6066). See NewDynamicProxyCore.
	useRequestHostAsSNI bool

	// Appended by Zoraxy project
}

type ResponseRewriteRuleSet struct {
	/* Basic Rewrite Rulesets */
	ProxyDomain       string
	OriginalHost      string
	UseTLS            bool
	NoCache           bool
	PathPrefix        string // Vdir prefix for root, / will be rewrite to this
	UpstreamHeaders   [][]string
	DownstreamHeaders [][]string

	/* Advance Usecase Options */
	HostHeaderOverwrite            string // Force overwrite of request "Host" header (advanced usecase)
	NoRemoveHopByHop               bool   // Do not remove hop-by-hop headers (advanced usecase)
	NoRemoveUserAgentHeader        bool   // Do not remove User-Agent header from server response (advanced usecase)
	DisableChunkedTransferEncoding bool   // Disable chunked transfer encoding
	ForceHTTP11                    bool   // Force use HTTP/1.1 for upstream connection
	EnableNTLM                     bool   // Pin one upstream connection to each client connection, required by NTLM / Negotiate authentication
	AllowConnect                   bool   // Allow HTTP CONNECT tunneling; when true the target is validated against ProxyDomain
	AllowUpgrade                   bool   // Allow generic HTTP protocol upgrades (e.g. TS2021) to be forwarded to the upstream

	/* System Information Payload */
	DevelopmentMode bool   // Inject dev mode information to requests
	Version         string // Version number of Zoraxy, use for X-Proxy-By

	/* HTTP/3 (QUIC) */
	AltSvc string // Alt-Svc header value to advertise HTTP/3 support; empty = no header

	/* Upstream Response Information (written back by dpcore after the upstream responded) */
	UpstreamLatency     time.Duration // Time from sending the request until the upstream response headers arrived (TTFB)
	UpstreamContentType string        // Content-Type header of the upstream response
}

type DpcoreOptions struct {
	IgnoreTLSVerification   bool          // Disable all TLS verification when request pass through this proxy router
	FlushInterval           time.Duration // Duration to flush in normal requests. Stream request or keep-alive request will always flush with interval of -1 (immediately)
	MaxConcurrentConnection int           // Maxmium idle connections kept open to this server
	DisableKeepAlive        bool          // Open a new upstream connection for every request
	ResponseHeaderTimeout   int64         // Timeout for response header, set to 0 for default
	DevelopmentMode         bool          // Enable development mode for this proxy core
	UpstreamTLSServerName   string        // Override the TLS SNI / cert verification hostname for HTTPS upstreams. Empty = derive from the upstream address
}

// sniServerName normalizes a host value into a usable TLS SNI ServerName.
// It strips any port and returns "" if the result is empty or an IP literal,
// which Go omits from the ClientHello anyway (crypto/tls hostnameInSNI, RFC 6066).
func sniServerName(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func NewDynamicProxyCore(target *url.URL, prepender string, dpcOptions *DpcoreOptions) *ReverseProxy {
	targetQuery := target.RawQuery
	director := func(req *http.Request) {
		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host
		req.URL.Path, req.URL.RawPath = joinURLPath(target, req.URL)
		if targetQuery == "" || req.URL.RawQuery == "" {
			req.URL.RawQuery = targetQuery + req.URL.RawQuery
		} else {
			req.URL.RawQuery = targetQuery + "&" + req.URL.RawQuery
		}
	}

	thisTransporter := newBaseTransport(dpcOptions)

	// Set the correct SNI for HTTPS backends at creation time.
	// Each ReverseProxy instance targets one backend, so this is safe and avoids
	// per-request transport cloning that defeats connection pooling.
	useRequestHostAsSNI := false
	if strings.EqualFold(target.Scheme, "https") {
		// An admin configured SNI (see #1088 follow up, from the endpoint's
		// "Overwrite Host Header" value) takes precedence over the upstream address.
		// This allows an upstream to be addressed by a name that its certificate does
		// not cover (e.g. a Docker service name) while keeping certificate
		// verification enabled and verified against the configured hostname.
		serverName := sniServerName(dpcOptions.UpstreamTLSServerName)
		if serverName == "" {
			serverName = target.Hostname()
		}
		cfg := &tls.Config{ServerName: serverName}
		if dpcOptions.IgnoreTLSVerification {
			cfg.InsecureSkipVerify = true
		}
		// A ServerName that is an IP literal is dropped from the TLS ClientHello
		// by Go (crypto/tls hostnameInSNI, per RFC 6066), leaving the handshake
		// with no SNI. That breaks SNI-routed HTTPS upstreams addressed by IP
		// (e.g. a backend reachable only by IP but serving a cert for the proxied
		// domain). In that case, leave the shared ServerName empty and derive the
		// SNI from the request host per-request. This restores the pre-#1088
		// behavior for IP upstreams only, so hostname upstreams keep the shared
		// ServerName and their connection pooling.
		if net.ParseIP(serverName) != nil {
			cfg.ServerName = ""
			useRequestHostAsSNI = true
		}
		thisTransporter.TLSClientConfig = cfg
	}

	return &ReverseProxy{
		Director:            director,
		Prepender:           prepender,
		FlushInterval:       dpcOptions.FlushInterval,
		Verbal:              dpcOptions.DevelopmentMode,
		Transport:           thisTransporter,
		useRequestHostAsSNI: useRequestHostAsSNI,
	}
}

func joinURLPath(a, b *url.URL) (path, rawpath string) {
	apath, bpath := a.EscapedPath(), b.EscapedPath()
	aslash, bslash := strings.HasSuffix(apath, "/"), strings.HasPrefix(bpath, "/")

	switch {
	case aslash && bslash:
		return a.Path + b.Path[1:], apath + bpath[1:]
	case !aslash && !bslash:
		return a.Path + "/" + b.Path, apath + "/" + bpath
	default:
		return a.Path + b.Path, apath + bpath
	}
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// copyTrailers hands the upstream's response trailers to the client once the
// body has been copied. Trailers announced in the response headers are already
// declared on dst. Any others, such as the grpc-status a gRPC server sends
// without announcing it, are only sent by net/http when their key carries
// http.TrailerPrefix, otherwise they are silently dropped.
func copyTrailers(dst, trailers http.Header, announced int) {
	if len(trailers) == announced {
		copyHeader(dst, trailers)
		return
	}
	for k, vv := range trailers {
		k = http.TrailerPrefix + k
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// Hop-by-hop headers. These are removed when sent to the backend.
// http://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection", // non-standard but still sent by libcurl and rejected by e.g. google
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",      // canonicalized version of "TE"
	"Trailer", // not Trailers per URL above; http://www.rfc-editor.org/errata_search.php?eid=4522
	"Transfer-Encoding",
	//"Upgrade", // handled by websocket proxy in higher layer abstraction
}

// Copy response from src to dst with given flush interval, reference from httputil.ReverseProxy
func (p *ReverseProxy) copyResponse(dst http.ResponseWriter, src io.Reader, flushInterval time.Duration) error {
	var w io.Writer = dst
	if flushInterval != 0 {
		mlw := &maxLatencyWriter{
			dst:     dst,
			flush:   http.NewResponseController(dst).Flush,
			latency: flushInterval,
		}

		defer mlw.stop()
		// set up initial timer so headers get flushed even if body writes are delayed
		mlw.flushPending = true
		mlw.t = time.AfterFunc(flushInterval, mlw.delayedFlush)
		w = mlw
	}

	var buf []byte
	_, err := p.copyBuffer(w, src, buf)
	return err
}

// Copy with given buffer size. Default to 64k
func (p *ReverseProxy) copyBuffer(dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	if len(buf) == 0 {
		buf = make([]byte, 64*1024)
	}

	var written int64
	for {
		nr, rerr := src.Read(buf)
		if rerr != nil && rerr != io.EOF && rerr != context.Canceled {
			p.logf("dpcore read error during body copy: %v", rerr)
		}

		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}

			if werr != nil {
				return written, werr
			}

			if nr != nw {
				return written, io.ErrShortWrite
			}
		}

		if rerr != nil {
			if rerr == io.EOF {
				rerr = nil
			}
			return written, rerr
		}
	}
}

func (p *ReverseProxy) logf(format string, args ...any) {
	if p.ErrorLog != nil {
		p.ErrorLog.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

func newBaseTransport(opts *DpcoreOptions) *http.Transport {
	optimalConcurrentConnection := 256
	if opts.MaxConcurrentConnection > 0 {
		optimalConcurrentConnection = opts.MaxConcurrentConnection
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          optimalConcurrentConnection * 2,
		MaxIdleConnsPerHost:   optimalConcurrentConnection,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
		DisableKeepAlives:     opts.DisableKeepAlive,
	}

	if opts.ResponseHeaderTimeout > 0 {
		tr.ResponseHeaderTimeout = time.Duration(opts.ResponseHeaderTimeout) * time.Millisecond
	}

	if opts.IgnoreTLSVerification {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	return tr
}

func (p *ReverseProxy) ProxyHTTP(rw http.ResponseWriter, req *http.Request, rrr *ResponseRewriteRuleSet) (int, error) {
	transport := p.Transport

	// Bind cancel context to request
	outreq := req.Clone(req.Context())
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	outreq = outreq.WithContext(ctx)

	p.Director(outreq)
	outreq.Close = false

	// Only skip origin rewrite iff proxy target require TLS and it is external domain name like github.com
	if rrr.HostHeaderOverwrite != "" {
		// Use user defined overwrite header value, see issue #255
		outreq.Host = rrr.HostHeaderOverwrite
	} else if !rrr.UseTLS || !isExternalDomainName(rrr.ProxyDomain) {
		// Always use the original host, see issue #164
		outreq.Host = rrr.OriginalHost
	}

	// We may modify the header (shallow copied above), so we only copy it.
	outreq.Header = make(http.Header)
	copyHeader(outreq.Header, req.Header)

	// Capture the requested upgrade before the hop-by-hop removal strips it, see issue #1290
	reqUpType := upgradeType(outreq.Header)
	if reqUpType != "" {
		if !isPrintableASCII(reqUpType) {
			return http.StatusBadRequest, errors.New("client requested an invalid upgrade protocol")
		}
		if !rrr.AllowUpgrade {
			http.Error(rw, "Protocol upgrades are not enabled for this endpoint", http.StatusForbidden)
			return http.StatusForbidden, nil
		}
	}

	// "TE: trailers" tells the upstream the client accepts trailers. gRPC
	// servers require it, so it has to survive the hop-by-hop removal below,
	// as it does in net/http/httputil.ReverseProxy
	acceptsTrailers := headerContainsToken(outreq.Header, "Te", "trailers")

	// Remove hop-by-hop headers.
	// RFC 9114 §4.2 forbids connection-specific header fields in HTTP/3, so
	// they are always stripped from H3 requests even when hop-by-hop removal
	// is disabled for this endpoint (the flag only applies to HTTP/1.1 upstreams).
	if !rrr.NoRemoveHopByHop || req.ProtoMajor == 3 {
		removeHeaders(outreq.Header)
		if acceptsTrailers {
			outreq.Header.Set("Te", "trailers")
		}
	}

	if rrr.NoCache {
		setNoCacheHeader(outreq.Header)
	}

	// Restore the upgrade headers so the upstream still sees the upgrade request
	if reqUpType != "" {
		restoreUpgradeHeaders(outreq.Header, reqUpType)
	}

	// Add X-Forwarded-For Header.
	addXForwardedForHeader(outreq)

	// Add user defined headers (to upstream)
	injectUserDefinedHeaders(outreq.Header, rrr.UpstreamHeaders)

	// Rewrite outbound UA top upstream, must be after user headers
	rewriteUserAgent(outreq.Header, "Zoraxy/"+rrr.Version)

	// Fix proxmox transfer encoding bug if detected Proxmox Cookie
	if rrr.DisableChunkedTransferEncoding || domainsniff.IsProxmox(req) {
		outreq.TransferEncoding = []string{"identity"}
	}

	markEmptyBody(outreq)

	// Fix for #997
	// Only clone transport when configuration needs to change to preserve connection pooling.
	// Fix for #1088
	// No per-request SNI cloning is needed because ServerName is set on the shared
	// transport during NewDynamicProxyCore initialization.
	needClone := false
	var trc *http.Transport

	var pinned http.RoundTripper
	if rrr.EnableNTLM {
		// The pinned transport already speaks HTTP/1.1 only and carries the SNI,
		// and it must not be cloned per request: a clone has its own connections
		pinned = p.pinnedTransport(req, outreq.Host)
		if pinned == nil {
			// Never fall back to the shared transport: its pooled connections
			// may already be authenticated by another client. This is reached
			// by a request over HTTP/2 or HTTP/3, e.g. on a connection opened
			// without or for another SNI; 421 makes the client retry on a new
			// connection.
			http.Error(rw, "This endpoint is only served over HTTP/1.1", http.StatusMisdirectedRequest)
			return http.StatusMisdirectedRequest, nil
		}
	}

	if pinned != nil {
		transport = pinned
	} else if tr, ok := transport.(*http.Transport); ok {
		// HTTP/2 has no upgrade mechanism, so an upgrade request must use HTTP/1.1 upstream
		if rrr.ForceHTTP11 || reqUpType != "" {
			trc = tr.Clone()
			needClone = true
			// Disable HTTP/2 by setting TLSNextProto to a non-nil empty map
			trc.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
			trc.ForceAttemptHTTP2 = false
		}

		// For IP-addressed HTTPS upstreams the shared transport carries no SNI
		// (see NewDynamicProxyCore). Derive it from the request host so the
		// backend still receives a valid SNI and can present the right cert.
		if p.useRequestHostAsSNI {
			// Skip if empty or itself an IP (Go would omit an IP from the ClientHello).
			if serverName := sniServerName(outreq.Host); serverName != "" {
				if !needClone {
					trc = tr.Clone()
					needClone = true
				}
				cfg := &tls.Config{}
				if trc.TLSClientConfig != nil {
					cfg = trc.TLSClientConfig.Clone()
				}
				cfg.ServerName = serverName
				trc.TLSClientConfig = cfg
			}
		}

		if needClone {
			transport = trc
		}
	}

	// Perform the request to the backend server
	roundTripStart := time.Now()
	res, err := transport.RoundTrip(outreq)
	if err != nil {
		if p.Verbal {
			p.logf("http: proxy error: %v", err)
		}
		return http.StatusBadGateway, err
	}

	// Report the upstream response time and content type back to the caller for statistics
	rrr.UpstreamLatency = time.Since(roundTripStart)
	rrr.UpstreamContentType = res.Header.Get("Content-Type")

	// An upgraded connection is a raw byte tunnel, not a response body to be rewritten
	if res.StatusCode == http.StatusSwitchingProtocols {
		return p.handleUpgradeResponse(rw, reqUpType, res)
	}

	// Remove hop-by-hop headers listed in the "Connection" header of the response
	// RFC 9114 §4.2 forbids connection-specific header fields in HTTP/3 responses;
	// clients reject them. Always strip them for H3 requests even when hop-by-hop
	// removal is disabled for this endpoint (the flag only applies to HTTP/1.1 upstreams).
	if !rrr.NoRemoveHopByHop || req.ProtoMajor == 3 {
		removeHeaders(res.Header)
	}

	if rrr.NoCache {
		setNoCacheHeader(res.Header)
	}

	// Remove the User-Agent header if exists
	if _, ok := res.Header["User-Agent"]; ok && !rrr.NoRemoveUserAgentHeader {
		// Server to client request should not contains a User-Agent header
		res.Header.Del("User-Agent")
	}

	if p.ModifyResponse != nil {
		if err := p.ModifyResponse(res); err != nil {
			if p.Verbal {
				p.logf("http: proxy error: %v", err)
			}

			//rw.WriteHeader(http.StatusBadGateway)
			return http.StatusBadGateway, err
		}
	}

	// Add debug X-Proxy-By tracker
	if rrr.DevelopmentMode {
		res.Header.Set("x-proxy-by", "zoraxy/"+rrr.Version)
	}

	// Custom Location header rewriter functions
	if res.Header.Get("Location") != "" {
		locationRewrite := res.Header.Get("Location")
		originLocation := res.Header.Get("Location")
		res.Header.Set("zr-origin-location", originLocation)
		decodedOriginLocation, err := url.PathUnescape(originLocation)
		if err == nil {
			originLocation = decodedOriginLocation
		}
		if strings.HasPrefix(originLocation, "http://") || strings.HasPrefix(originLocation, "https://") {
			// Full path
			// Replace the forwarded target with expected Host
			lr, err := replaceLocationHost(locationRewrite, rrr, req.TLS != nil)
			if err == nil {
				locationRewrite = lr
			}
		} else if strings.HasPrefix(originLocation, "/") && rrr.PathPrefix != "" {
			// Back to the root of this proxy host
			trimmedPrefix := strings.TrimSuffix(rrr.PathPrefix, "/")
			// Avoid double-prepending if the backend already returns a Location
			// See issue #1106
			if trimmedPrefix != "" && (strings.HasPrefix(originLocation, trimmedPrefix+"/") || originLocation == trimmedPrefix) {
				// Nginx location behavior: Upstream knows about the path prefix and has already included it in the Location header
				// e.g. PathPrefix=/proxy, backend returns Location: /proxy/foo, do not rewrite and keep it as /proxy/foo
				locationRewrite = originLocation
			} else {
				// Apache Virtual Directory behavior: Upstream is not aware of the path prefix and returns a Location header without the prefix.
				// We need to prepend the prefix to the Location header to make it work.
				// e.g. PathPrefix=/proxy, backend returns Location: /bar, rewrite to /proxy/bar
				locationRewrite = trimmedPrefix + originLocation
			}
		}
		// } else {
		// 	//Relative path. Do not modifiy location header
		// }

		// Custom redirection to this rproxy relative path
		res.Header.Set("Location", locationRewrite)
	}

	// Add user defined headers (to downstream)
	injectUserDefinedHeaders(res.Header, rrr.DownstreamHeaders)

	// Copy header from response to client.
	copyHeader(rw.Header(), res.Header)

	// inject permission policy headers
	permissionpolicy.InjectPermissionPolicyHeader(rw, nil)

	// The "Trailer" header isn't included in the Transport's response, Build it up from Trailer.
	announcedTrailers := len(res.Trailer)
	if announcedTrailers > 0 {
		trailerKeys := make([]string, 0, len(res.Trailer))
		for k := range res.Trailer {
			trailerKeys = append(trailerKeys, k)
		}
		rw.Header().Add("Trailer", strings.Join(trailerKeys, ", "))
	}

	// Advertise HTTP/3 (QUIC) support via Alt-Svc header so browsers can upgrade
	if rrr.AltSvc != "" {
		rw.Header().Set("Alt-Svc", rrr.AltSvc)
	}

	rw.WriteHeader(res.StatusCode)
	if announcedTrailers > 0 {
		// Force chunking if we saw a response trailer.
		// This prevents net/http from calculating the length for short
		// bodies and adding a Content-Length.
		if fl, ok := rw.(http.Flusher); ok {
			fl.Flush()
		}
	}

	// Get flush interval in real time and start copying the request
	flushInterval := p.getFlushInterval(req, res)
	if err := p.copyResponse(rw, res.Body, flushInterval); err != nil && !isClientAbort(req, err) {
		p.logf("http: proxy error: %v", err)
	}

	// close now, instead of defer, to populate res.Trailer
	if err := res.Body.Close(); err != nil && !isClientAbort(req, err) {
		p.logf("http: proxy error: %v", err)
	}
	copyTrailers(rw.Header(), res.Trailer, announcedTrailers)

	return res.StatusCode, nil
}

// isClientAbort reports whether copying a response failed because the client left early, like
// a cancelled download or a closed tab. The server cancels the request context in that case.
// It also does so when its own write timeout cuts the response, which is a real failure.
func isClientAbort(req *http.Request, err error) bool {
	return errors.Is(req.Context().Err(), context.Canceled) && !netutils.IsTimeoutError(err)
}

func (p *ReverseProxy) ProxyHTTPS(rw http.ResponseWriter, req *http.Request, rrr *ResponseRewriteRuleSet) (int, error) {
	// Validate the CONNECT target against the configured upstream before hijacking
	// so that http.Error still works if validation fails.
	connectTarget := req.URL.Host
	if !strings.Contains(connectTarget, ":") {
		connectTarget += ":443"
	}
	allowedHost := rrr.ProxyDomain
	if !strings.Contains(allowedHost, ":") {
		if rrr.UseTLS {
			allowedHost += ":443"
		} else {
			allowedHost += ":80"
		}
	}
	if connectTarget != allowedHost {
		http.Error(rw, "Forbidden", http.StatusForbidden)
		return http.StatusForbidden, errors.New("CONNECT to " + connectTarget + " denied: target must match the configured upstream")
	}

	hij, ok := rw.(http.Hijacker)
	if !ok {
		p.logf("http server does not support hijacker")
		return http.StatusNotImplemented, errors.New("http server does not support hijacker")
	}

	clientConn, _, err := hij.Hijack()
	if err != nil {
		if p.Verbal {
			p.logf("http: proxy error: %v", err)
		}
		return http.StatusInternalServerError, err
	}

	// Extract SNI/hostname for TLS handshake
	host := req.URL.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	serverName := ""
	//if p.Transport != nil {
	//	if tr, ok := p.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil && tr.TLSClientConfig.ServerName != "" {
	//		serverName = tr.TLSClientConfig.ServerName
	//	}
	//}
	if serverName == "" {
		serverName = req.URL.Hostname()
	}

	// Connect with SNI offload
	tlsConfig := &tls.Config{
		ServerName: serverName,
	}
	proxyConn, err := tls.Dial("tcp", host, tlsConfig)
	if err != nil {
		if p.Verbal {
			p.logf("http: proxy error: %v", err)
		}
		if err := clientConn.Close(); err != nil {
			p.logf("http: proxy error: %v", err)
		}
		return http.StatusInternalServerError, err
	}

	// The returned net.Conn may have read or write deadlines
	// already set, depending on the configuration of the
	// Server, to set or clear those deadlines as needed
	// we set timeout to 5 minutes
	deadline := time.Now()
	if p.Timeout == 0 {
		deadline = deadline.Add(time.Minute * 5)
	} else {
		deadline = deadline.Add(p.Timeout)
	}

	err = clientConn.SetDeadline(deadline)
	if err != nil {
		if p.Verbal {
			p.logf("http: proxy error: %v", err)
		}
		return http.StatusGatewayTimeout, err
	}

	err = proxyConn.SetDeadline(deadline)
	if err != nil {
		if p.Verbal {
			p.logf("http: proxy error: %v", err)
		}

		return http.StatusGatewayTimeout, err
	}

	_, err = clientConn.Write([]byte("HTTP/1.0 200 OK\r\n\r\n"))
	if err != nil {
		if p.Verbal {
			p.logf("http: proxy error: %v", err)
		}

		return http.StatusInternalServerError, err
	}

	// Both directions close both ends, so the slower one always finds them closed
	logTunnelError := func(err error) {
		if err != nil && !netutils.IsConnClosedError(err) {
			p.logf("http: proxy error: %v", err)
		}
	}

	go func() {
		_, err := io.Copy(clientConn, proxyConn)
		logTunnelError(err)
		logTunnelError(clientConn.Close())
		logTunnelError(proxyConn.Close())
	}()

	_, err = io.Copy(proxyConn, clientConn)
	logTunnelError(err)
	logTunnelError(proxyConn.Close())
	logTunnelError(clientConn.Close())

	return http.StatusOK, nil
}

func (p *ReverseProxy) ServeHTTP(rw http.ResponseWriter, req *http.Request, rrr *ResponseRewriteRuleSet) (int, error) {
	if req.Method == "CONNECT" {
		if !rrr.AllowConnect {
			http.Error(rw, "Method Not Allowed", http.StatusMethodNotAllowed)
			return http.StatusMethodNotAllowed, nil
		}
		return p.ProxyHTTPS(rw, req, rrr)
	}
	return p.ProxyHTTP(rw, req, rrr)
}
