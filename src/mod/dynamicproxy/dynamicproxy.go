package dynamicproxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	proxyproto "github.com/c0va23/go-proxyprotocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"imuslab.com/zoraxy/mod/dynamicproxy/captcha"
	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/pathmatch"
)

/*
	Zoraxy Dynamic Proxy
*/

// configureHTTP2 applies the HTTP/2 options to the TLS listener.
//
// ServeTLS silently enables HTTP/2 whenever TLSNextProto is nil, which leaves none
// of the HTTP/2 parameters reachable. This makes them tunable, and lets HTTP/2 be
// turned off entirely as a workaround for clients that stall on it. See issue #1231.
func (router *Router) configureHTTP2(srv *http.Server) {
	if srv.Protocols == nil {
		srv.Protocols = new(http.Protocols)
	}

	if router.Option.DisableHttp2 {
		srv.Protocols.SetHTTP1(true)
		srv.Protocols.SetHTTP2(false)
		router.Option.Logger.PrintAndLog("dprouter", "HTTP/2 disabled on TLS listener, serving HTTP/1.1 only", nil)
		return
	}

	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)

	if router.Option.H2MaxConcurrentStreams == 0 && router.Option.H2MaxReceiveBufferPerConnection == 0 && router.Option.H2MaxReceiveBufferPerStream == 0 {
		// Nothing to override. If value under Server.HTTP2 is empty or zero
		// The default value will use, so skipping this keeps the default build byte-for-byte as it was.
		return
	}

	srv.HTTP2 = &http.HTTP2Config{
		MaxConcurrentStreams:          router.Option.H2MaxConcurrentStreams,
		MaxReceiveBufferPerConnection: router.Option.H2MaxReceiveBufferPerConnection,
		MaxReceiveBufferPerStream:     router.Option.H2MaxReceiveBufferPerStream,
	}
}

// getAltSvcValue returns the Alt-Svc header value to advertise HTTP/3 support.
// Returns empty string when H3 is not active (disabled, no TLS, PROXY protocol
// conflict, or the QUIC listener is not running).
func (router *Router) getAltSvcValue() string {
	if !router.Option.EnableH3 || !router.Option.UseTls || router.Option.UseProxyProtocol || router.h3Server == nil {
		return ""
	}
	return `h3=":` + strconv.Itoa(router.Option.Port) + `"; ma=86400`
}

// getAltSvcValueFor is getAltSvcValue for a request to the given endpoint.
// HTTP/3 is not advertised for endpoints with EnableNTLM, as NTLM only works
// over HTTP/1.1.
func (router *Router) getAltSvcValueFor(ep *ProxyEndpoint) string {
	if ep != nil && ep.EnableNTLM {
		return ""
	}
	return router.getAltSvcValue()
}

// getConfigForClient returns a tls.Config.GetConfigForClient callback that
// offers HTTP/1.1 only to clients connecting to an endpoint with EnableNTLM.
// Browsers do not run NTLM over HTTP/2, and connection pinning needs one
// request at a time per client connection. base is the listener's TLS config.
// next is the callback this one wraps (the mTLS one), or nil: every other host
// gets exactly what next returns, and an endpoint with EnableNTLM gets a
// HTTP/1.1 only copy of it.
func (router *Router) getConfigForClient(base *tls.Config, next func(*tls.ClientHelloInfo) (*tls.Config, error)) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	var cache sync.Map // Source config -> HTTP/1.1 only copy, keeps session ticket keys stable across handshakes
	return func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		var cfg *tls.Config
		if next != nil {
			var err error
			cfg, err = next(chi)
			if err != nil {
				return nil, err
			}
		}
		if chi.ServerName == "" {
			return cfg, nil
		}
		ep := router.GetProxyEndpointFromHostname(chi.ServerName)
		if ep == nil || !ep.EnableNTLM {
			return cfg, nil
		}

		source := cfg
		if source == nil {
			source = base
		}
		if cached, ok := cache.Load(source); ok {
			return cached.(*tls.Config), nil
		}
		http1Only := source.Clone()
		http1Only.GetConfigForClient = nil
		http1Only.NextProtos = []string{"http/1.1"}
		cache.Store(source, http1Only)
		return http1Only, nil
	}
}

// trackConnPins lets srv close the pinned upstream connections of a client
// connection together with that client connection. Without it, requests
// served by srv are never pinned.
func (router *Router) trackConnPins(srv *http.Server) {
	srv.ConnContext = router.connPins.ConnContext
	srv.ConnState = router.connPins.ConnState
}

// startH3Listener boots the HTTP/3 (QUIC) listener on the same port as the TLS
// listener. It reuses the router's mux (http.Handler) and the TlsManager's
// GetCertificate callback. The UDP socket is bound synchronously so bind errors
// are returned to the caller; serving happens in the background. The listener
// connection is stored on the router and closed by StopProxyService via
// srv.Shutdown(ctx) followed by closing the connection.
//
// Limitations:
//   - PROXY protocol is not supported on the QUIC listener (quic-go limitation).
//     If UseProxyProtocol is true, the QUIC listener is skipped with a warning.
//   - UDP port must be reachable on the firewall / container publish map.
func (router *Router) startH3Listener(tlsConfig *tls.Config) (*http3.Server, error) {
	router.h3Conn = nil

	if !router.Option.EnableH3 {
		return nil, nil
	}

	if router.Option.UseProxyProtocol {
		router.Option.Logger.PrintAndLog("dprouter", "HTTP/3 (QUIC) disabled: PROXY protocol is enabled and quic-go does not support PROXY protocol on QUIC listeners", nil)
		return nil, nil
	}

	// quic-go requires NextProtos to be set to ["h3"] on the TLS config; use a
	// clone so we don't perturb the TCP listener's ALPN (h2/http/1.1).
	h3TLSConfig := tlsConfig.Clone()
	h3TLSConfig.NextProtos = []string{"h3"}

	port := strconv.Itoa(router.Option.Port)

	srv := &http3.Server{
		Addr:      ":" + port,
		Handler:   router.mux,
		TLSConfig: h3TLSConfig,
		// Explicitly disable 0-RTT: quic-go enables Allow0RTT by default when no
		// QUICConfig is set. Early data is replayable and http3 does not expose an
		// early-data marker to handlers, so replay gating is not implementable here.
		QUICConfig: &quic.Config{
			Allow0RTT: false,
		},
	}

	if router.Option.H3MaxConcurrentStreams > 0 {
		srv.QUICConfig.MaxIncomingStreams = int64(router.Option.H3MaxConcurrentStreams)
	}

	// Bind the UDP socket synchronously so bind failures (e.g. port occupied)
	// are reported to the caller instead of silently not serving. The listener
	// connection is owned by us: quic-go's Serve does not close a caller-supplied
	// net.PacketConn, so StopProxyService closes it after Shutdown.
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: router.Option.Port})
	if err != nil {
		return nil, err
	}
	router.h3Conn = udpConn

	router.Option.Logger.PrintAndLog("dprouter", "HTTP/3 (QUIC) listener starting on UDP :"+port, nil)

	go func() {
		defer func() { _ = udpConn.Close() }()
		if err := srv.Serve(udpConn); err != nil && err != http.ErrServerClosed && !errors.Is(err, net.ErrClosed) {
			router.Option.Logger.PrintAndLog("dprouter", "HTTP/3 listener stopped", err)
		}
	}()

	return srv, nil
}

func NewDynamicProxy(option RouterOption) (*Router, error) {
	proxyMap := sync.Map{}
	thisRouter := Router{
		Option:              &option,
		ProxyEndpoints:      &proxyMap,
		Running:             false,
		server:              nil,
		routingRules:        []*RoutingRule{},
		loadBalancer:        option.LoadBalancer,
		rateLimitCounter:    RequestCountPerIpTable{},
		captchaSessionStore: captcha.NewSessionStore(),
		secondaryServers:    make(map[string]*http.Server),
		secondaryStopChans:  make(map[string]chan bool),
	}

	thisRouter.mux = &ProxyHandler{
		Parent: &thisRouter,
	}

	return &thisRouter, nil
}

// Update TLS setting in runtime. Will restart the proxy server
// if it is already running in the background
func (router *Router) UpdateTLSSetting(tlsEnabled bool) {
	router.Option.UseTls = tlsEnabled
	_ = router.Restart()
}

// Update TLS Version in runtime. Will restart proxy server if running.
// Set this to true to force TLS 1.2 or above
func (router *Router) SetTlsMinVersion(minTlsVersion uint16) error {
	router.Option.MinTLSVersion = minTlsVersion
	return router.Restart()
}

// Update TLS cipher profile in runtime. Will restart proxy server if running.
func (router *Router) SetTlsCipherProfile(profile TlsCipherProfile) error {
	router.Option.TlsCipherProfile = profile
	if router.Running {
		return router.Restart()
	}
	return nil
}

// Update port 80 listener state
func (router *Router) UpdatePort80ListenerState(useRedirect bool) {
	router.Option.ListenOnPort80 = useRedirect
	_ = router.Restart()
}

// Get the current port 80 listener state (whether it's actually running)
func (router *Router) GetPort80ListenerState() bool {
	if !router.Running {
		return false
	}
	// Check if port 80 listener is enabled in config and actually running
	return router.Option.ListenOnPort80 && router.tlsRedirectStop != nil
}

// Update https redirect, which will require updates
func (router *Router) UpdateHttpToHttpsRedirectSetting(useRedirect bool) {
	router.Option.ForceHttpsRedirect = useRedirect
	_ = router.Restart()
}

// Start the dynamic routing
func (router *Router) StartProxyService() error {
	// Create a new server object
	if router.server != nil {
		return errors.New("reverse proxy server already running")
	}

	// Check if root route is set
	if router.Root == nil {
		return errors.New("reverse proxy router root not set")
	}

	minVersion := tls.VersionTLS12 // Default to TLS 1.2
	if router.Option.MinTLSVersion != 0 {
		minVersion = int(router.Option.MinTLSVersion)
	}

	config := &tls.Config{
		GetCertificate: router.Option.TlsManager.GetCert,
		MinVersion:     uint16(minVersion),
	}
	config.GetConfigForClient = router.newMTLSConfigForClient(config)

	// Apply the TLS cipher profile (default = Go defaults, see tlscipherprofile.go)
	ApplyTlsCipherProfile(config, router.Option.TlsCipherProfile)

	// Serve endpoints with EnableNTLM over HTTP/1.1 only, on top of the mTLS callback
	config.GetConfigForClient = router.getConfigForClient(config, config.GetConfigForClient)

	// Start rate limitor
	err := router.startRateLimterCounterResetTicker()
	if err != nil {
		return err
	}
	if router.Option.UseTls {
		router.server = &http.Server{
			Addr:      ":" + strconv.Itoa(router.Option.Port),
			Handler:   router.mux,
			TLSConfig: config,
			// ReadHeaderTimeout bounds the slowloris window without affecting
			// long-lived bodies (uploads, SSE, streaming). IdleTimeout reaps
			// idle keep-alive connections. WriteTimeout left at 0 by default
			// so legitimate long-running requests still work.
			ReadHeaderTimeout: time.Duration(router.Option.ReadHeaderTimeout) * time.Second,
			WriteTimeout:      time.Duration(router.Option.WriteTimeout) * time.Second,
			IdleTimeout:       time.Duration(router.Option.IdleTimeout) * time.Second,
		}
		router.trackConnPins(router.server)

		router.configureHTTP2(router.server)

		router.Running = true
		if router.Option.Port != 80 && router.Option.ListenOnPort80 && !netutils.CheckIfPortOccupied(80) {
			// Add a 80 to 443 redirector
			httpServer := &http.Server{
				Addr: ":80",
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Check if the domain requesting allow non TLS mode
					domainOnly := r.Host
					if strings.Contains(r.Host, ":") {
						hostPath := strings.Split(r.Host, ":")
						domainOnly = hostPath[0]
					}
					sep := router.GetProxyEndpointFromHostname(domainOnly)
					if sep != nil && sep.BypassGlobalTLS {
						// Allow routing via non-TLS handler
						router.handleNonTLSRequest(w, r, sep)
						return
					}

					if router.Option.ForceHttpsRedirect {
						// Redirect to https is enabled
						protocol := "https://"
						if router.Option.Port == 443 {
							http.Redirect(w, r, protocol+r.Host+r.RequestURI, http.StatusTemporaryRedirect)
						} else {
							http.Redirect(w, r, protocol+r.Host+":"+strconv.Itoa(router.Option.Port)+r.RequestURI, http.StatusTemporaryRedirect)
						}
					} else {
						// Do not do redirection
						if sep != nil {
							// Sub-domain exists but not allow non-TLS access
							w.WriteHeader(http.StatusBadRequest)
							_, _ = w.Write([]byte("400 - Bad Request"))
						} else {
							// No defined sub-domain
							if router.Root.DefaultSiteOption == DefaultSite_NoResponse {
								// No response. Just close the connection
								hijacker, ok := w.(http.Hijacker)
								if !ok {
									w.Header().Set("Connection", "close")
									return
								}
								conn, _, err := hijacker.Hijack()
								if err != nil {
									w.Header().Set("Connection", "close")
									return
								}
								_ = conn.Close()
							} else {
								// Default behavior
								router.mux.ServeHTTP(w, r)
							}
						}
					}
				}),
				ReadHeaderTimeout: time.Duration(router.Option.ReadHeaderTimeout) * time.Second,
				WriteTimeout:      time.Duration(router.Option.WriteTimeout) * time.Second,
				IdleTimeout:       time.Duration(router.Option.IdleTimeout) * time.Second,
			}

			router.Option.Logger.PrintAndLog("dprouter", "Starting HTTP-to-HTTPS redirector (port 80)", nil)

			// Create a redirection stop channel
			router.trackConnPins(httpServer)
			stopChan := make(chan bool)

			// Start a blocking wait for shutting down the http to https redirection server
			go func() {
				<-stopChan
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpServer.Shutdown(ctx)
				router.Option.Logger.PrintAndLog("dprouter", "HTTP to HTTPS redirection listener stopped", nil)
			}()

			// Start the http server that listens to port 80 and redirect to 443
			go func() {
				if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					// Unable to startup port 80 listener. Handle shutdown process gracefully
					stopChan <- true
					// Disable port 80 listening to avoid terminating the whole process
					router.Option.ListenOnPort80 = false
					router.tlsRedirectStop = nil
					router.Option.Logger.PrintAndLog("dprouter", "Could not start HTTP-to-HTTPS redirector (port 80); disabling port 80 listener", err)
					return
				}
			}()
			router.tlsRedirectStop = stopChan
		}

		// Start the TLS server
		router.Option.Logger.PrintAndLog("dprouter", "Reverse proxy service started in the background (TLS mode)", nil)
		// Fixed #1206: passing the router.server into go routine to prevent nil pointer exception
		go func(srv *http.Server) {
			ln, err := net.Listen("tcp", srv.Addr)
			if err != nil {
				router.Option.Logger.PrintAndLog("dprouter", "Could not start proxy server (listen failed)", err)
				return
			}

			// Conditionally use PROXY protocol based on the experimental flag
			var finalListener net.Listener
			if router.Option.UseProxyProtocol {
				// Wrapper Proxy Protocol v1/v2
				finalListener = proxyproto.NewDefaultListener(ln)
				router.Option.Logger.PrintAndLog("dprouter", "PROXY protocol v1/v2 enabled for TLS listener", nil)
			} else {
				// Use direct TCP listener without PROXY protocol
				finalListener = ln
			}

			if err := srv.ServeTLS(finalListener, "", ""); err != nil && err != http.ErrServerClosed {
				router.Option.Logger.PrintAndLog("dprouter", "Could not start proxy server", err)
			}
		}(router.server)

		// Start HTTP/3 (QUIC) listener alongside the TLS server
		h3Srv, err := router.startH3Listener(config)
		if err != nil {
			router.Option.Logger.PrintAndLog("dprouter", "Could not start HTTP/3 listener", err)
		}
		router.h3Server = h3Srv
	} else {
		// Serve with non TLS mode
		router.tlsListener = nil
		if router.Option.EnableH3 {
			router.Option.Logger.PrintAndLog("dprouter", "HTTP/3 (QUIC) requires TLS; skipping QUIC listener in plain HTTP mode", nil)
		}
		router.server = &http.Server{
			Addr:    ":" + strconv.Itoa(router.Option.Port),
			Handler: router.mux,
			// See TLS branch above for rationale.
			ReadHeaderTimeout: time.Duration(router.Option.ReadHeaderTimeout) * time.Second,
			WriteTimeout:      time.Duration(router.Option.WriteTimeout) * time.Second,
			IdleTimeout:       time.Duration(router.Option.IdleTimeout) * time.Second,
		}
		router.trackConnPins(router.server)
		router.Running = true
		router.Option.Logger.PrintAndLog("dprouter", "Reverse proxy service started in the background (Plain HTTP mode)", nil)

		go func(srv *http.Server) {
			_ = srv.ListenAndServe()
		}(router.server) // Fixed #1206
	}

	// Start secondary listeners for alternative listening ports
	router.startSecondaryListeners()

	return nil
}

// handleNonTLSRequest handles HTTP requests for endpoints that allow plain HTTP access
// This is the common handler logic used by both port 80 listener and secondary listeners
func (router *Router) handleNonTLSRequest(w http.ResponseWriter, r *http.Request, sep *ProxyEndpoint) {
	// Access Check (blacklist / whitelist)
	ruleID := sep.AccessFilterUUID
	if sep.AccessFilterUUID == "" {
		// Use default rule
		ruleID = "default"
	}
	accessRule, err := router.Option.AccessController.GetAccessRuleByID(ruleID)
	if err == nil {
		isBlocked, _ := accessRequestBlocked(accessRule, router.errorPages(), w, r)
		if isBlocked {
			return
		}
	}

	// Client certificates cannot be verified over plain HTTP
	if handled, _, _ := router.checkMTLS(w, r, sep); handled {
		return
	}

	// Rate Limit
	if sep.RequireRateLimit {
		if err := router.handleRateLimit(w, r, sep); err != nil {
			return
		}
	}

	// CAPTCHA Gating
	if handled, _ := router.handleCaptchaGating(w, r, sep); handled {
		return
	}

	// Validate authentication using all configured auth methods (Basic, ForwardAuth, OAuth2, ZorxAuth)
	proxyHandler := router.mux.(*ProxyHandler)
	if handleAuthProviderRouting(sep, w, r, proxyHandler) {
		return
	}

	// Check if any virtual directory rules matches
	proxyingPath := strings.TrimSpace(r.RequestURI)
	targetProxyEndpoint := sep.GetVirtualDirectoryHandlerFromRequestURI(proxyingPath)
	if targetProxyEndpoint != nil && !targetProxyEndpoint.Disabled {
		// Virtual directory routing rule found. Route via vdir mode
		router.mux.(*ProxyHandler).vdirRequest(w, r, targetProxyEndpoint)
		return
	} else if !strings.HasSuffix(proxyingPath, "/") && sep.ProxyType != ProxyTypeRoot {
		potentialProxtEndpoint := sep.GetVirtualDirectoryHandlerFromRequestURI(proxyingPath + "/")
		if potentialProxtEndpoint != nil && !potentialProxtEndpoint.Disabled {
			// Missing tailing slash. Redirect to target proxy endpoint
			http.Redirect(w, r, r.RequestURI+"/", http.StatusTemporaryRedirect)
			if sep.shouldLogRequest(true) {
				clientIP := router.GetClientIPForEndpoint(r, sep)
				router.Option.Logger.LogHTTPRequest(r, "redirect", 307, r.Host, "", clientIP)
			}
			return
		}
	}

	selectedUpstream, err := router.loadBalancer.GetRequestUpstreamTarget(w, r, sep.ActiveOrigins, sep.UseStickySession, sep.DisableAutoFallback)
	if err != nil {
		serveProxyRequestError(w, 404, router, errorpage.ActionHostError)
		router.Option.Logger.PrintAndLog("dprouter", "failed to get upstream for hostname", err)
		router.logRequest(r, false, 404, "vdir-http", r.Host, "", sep)
		return
	}

	router.setForwardedHeaders(r)

	if isWebSocketRequest(r) {
		proxyHandler.hostWebSocketRequest(w, r, sep, selectedUpstream)
		return
	}

	// Rewrite host only after auth and routing, which need the original Host
	originalHostHeader := r.Host
	if r.URL != nil {
		r.Host = r.URL.Host
	} else {
		// Fallback when the upstream proxy screw something up in the header
		r.URL, _ = url.Parse(originalHostHeader)
	}

	endpointProxyRewriteRules := GetDefaultHeaderRewriteRules()
	if sep.HeaderRewriteRules != nil {
		endpointProxyRewriteRules = sep.HeaderRewriteRules
	}

	_, _ = selectedUpstream.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{
		ProxyDomain:             selectedUpstream.OriginIpOrDomain,
		OriginalHost:            originalHostHeader,
		UseTLS:                  selectedUpstream.RequireTLS,
		HostHeaderOverwrite:     endpointProxyRewriteRules.RequestHostOverwrite,
		NoRemoveHopByHop:        endpointProxyRewriteRules.DisableHopByHopHeaderRemoval,
		NoRemoveUserAgentHeader: endpointProxyRewriteRules.DisableUserAgentHeaderRemoval,
		EnableNTLM:              sep.EnableNTLM,
		AllowConnect:            sep.EnableConnectSupport,
		AllowUpgrade:            sep.EnableUpgradeForwarding,
		PathPrefix:              "",
		Version:                 sep.parent.Option.HostVersion,
		DevelopmentMode:         sep.parent.Option.DevelopmentMode,
		AltSvc:                  router.getAltSvcValueFor(sep),
	})
}

func (router *Router) handleCaptchaGating(w http.ResponseWriter, r *http.Request, sep *ProxyEndpoint) (handled bool, challenged bool) {
	if !sep.RequireCaptcha || !sep.CaptchaConfig.IsConfigured() {
		return false, false
	}

	// Resolve the client IP with the same trusted proxy policy used by access
	// rules and rate limiting, so a spoofed X-Real-Ip / X-Forwarded-For header
	// cannot satisfy a CIDR exception or be reported to the CAPTCHA provider
	clientIP := router.GetClientIPForEndpoint(r, sep)

	if r.URL.Path == captcha.VerifyPath {
		_ = captcha.HandleVerification(w, r, sep.CaptchaConfig, router.captchaSessionStore, clientIP)
		return true, false
	}

	if !captcha.ShouldEnforcePath(pathmatch.RequestTarget(r), sep.CaptchaConfig) {
		return false, false
	}

	if captcha.CheckException(r, sep.CaptchaConfig.ExceptionRules, clientIP) || captcha.CheckSession(r, router.captchaSessionStore) {
		return false, false
	}

	domain := r.Host
	if domain == "" {
		domain = sep.RootOrMatchingDomain
	}

	captcha.RenderChallenge(w, r, sep.CaptchaConfig, domain, router.Option.WebDirectory)
	return true, true
}

// startSecondaryListeners starts HTTP servers on secondary listening ports defined in proxy endpoints
func (router *Router) startSecondaryListeners() {
	commonPorts := router.GetCommonListeningPorts()

	for addr, domains := range commonPorts {
		// Skip if already listening on this address
		router.secondaryServerMutex.RLock()
		_, exists := router.secondaryServers[addr]
		router.secondaryServerMutex.RUnlock()

		if exists {
			continue
		}

		router.Option.Logger.PrintAndLog("dprouter", "Starting secondary listener on "+addr+" for domains: "+strings.Join(domains, ", "), nil)

		// Create HTTP server for this secondary port
		secondaryServer := &http.Server{
			Addr: addr,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Extract domain from request
				domainOnly := r.Host
				if strings.Contains(r.Host, ":") {
					hostPath := strings.Split(r.Host, ":")
					domainOnly = hostPath[0]
				}

				// Get the proxy endpoint for this domain
				sep := router.GetProxyEndpointFromHostname(domainOnly)

				// Check if this domain has this port in its listening ports
				if sep != nil && router.isDomainListeningOnPort(sep, addr) {
					// Handle the request through the common handler
					router.handleNonTLSRequest(w, r, sep)
					return
				}

				// No matching proxy rule for this domain+port combination
				// Use default site behavior
				// TODO: Make this behave like the primary listening port
				if router.Root.DefaultSiteOption == DefaultSite_NoResponse {
					// No response. Just close the connection
					hijacker, ok := w.(http.Hijacker)
					if !ok {
						w.Header().Set("Connection", "close")
						return
					}
					conn, _, err := hijacker.Hijack()
					if err != nil {
						w.Header().Set("Connection", "close")
						return
					}
					_ = conn.Close()
				} else {
					// Default behavior - return 404
					http.NotFound(w, r)
				}
			}),
			ReadHeaderTimeout: time.Duration(router.Option.ReadHeaderTimeout) * time.Second,
			WriteTimeout:      time.Duration(router.Option.WriteTimeout) * time.Second,
			IdleTimeout:       time.Duration(router.Option.IdleTimeout) * time.Second,
		}

		// Create stop channel
		router.trackConnPins(secondaryServer)
		stopChan := make(chan bool)

		// Store in maps
		router.secondaryServerMutex.Lock()
		router.secondaryServers[addr] = secondaryServer
		router.secondaryStopChans[addr] = stopChan
		router.secondaryServerMutex.Unlock()

		// Start shutdown handler
		go func(addr string) {
			<-stopChan
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = secondaryServer.Shutdown(ctx)
		}(addr)

		// Start the server
		go func(addr string) {
			if err := secondaryServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				router.Option.Logger.PrintAndLog("dprouter", "Secondary listener on "+addr+" failed", err)
			}
		}(addr)
	}
}

// isDomainListeningOnPort checks if a proxy endpoint has the specified address in its listening ports
func (router *Router) isDomainListeningOnPort(endpoint *ProxyEndpoint, addr string) bool {
	if endpoint == nil || endpoint.ListeningPorts == nil {
		return false
	}

	for _, port := range endpoint.ListeningPorts {
		if strings.TrimSpace(port) == addr {
			return true
		}
	}

	return false
}

// UpdateSecondaryListeners updates the secondary listeners based on current proxy endpoint configurations
// This is called when proxy endpoints are added, removed, or their listening ports are changed
func (router *Router) UpdateSecondaryListeners() {
	if !router.Running {
		return
	}

	// Get current listening ports from all endpoints
	newCommonPorts := router.GetCommonListeningPorts()

	// Stop listeners that are no longer needed
	router.secondaryServerMutex.Lock()
	for addr := range router.secondaryServers {
		if _, exists := newCommonPorts[addr]; !exists {
			// This port is no longer needed, stop it
			if stopChan, ok := router.secondaryStopChans[addr]; ok {
				stopChan <- true
			}
			delete(router.secondaryServers, addr)
			delete(router.secondaryStopChans, addr)
			router.Option.Logger.PrintAndLog("dprouter", "Stopped secondary listener on "+addr, nil)
		}
	}
	router.secondaryServerMutex.Unlock()

	// Start new listeners for new ports
	router.startSecondaryListeners()
}

// StopProxyService stops the proxy server and waits for all listeners to close
func (router *Router) StopProxyService() error {
	if router.server == nil && router.tlsListener == nil && router.tlsRedirectStop == nil && router.h3Server == nil && len(router.secondaryServers) == 0 {
		return errors.New("reverse proxy server already stopped")
	}

	var wg sync.WaitGroup

	// Stop main TLS/HTTP server
	if router.server != nil {
		wg.Add(1)
		go func(srv *http.Server) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := srv.Shutdown(ctx)
			if err != nil {
				router.Option.Logger.PrintAndLog("dprouter", "Graceful shutdown timeout, forcing close", err)
				// Force close if graceful shutdown times out
				_ = srv.Close()
			}
		}(router.server)
	}

	// Stop HTTP/3 (QUIC) listener
	if router.h3Server != nil {
		wg.Add(1)
		go func(srv *http3.Server, conn net.PacketConn) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := srv.Shutdown(ctx)
			if err != nil {
				router.Option.Logger.PrintAndLog("dprouter", "HTTP/3 graceful shutdown timeout, forcing close", err)
				_ = srv.Close()
			}
			// quic-go does not close a caller-supplied PacketConn; close it so
			// the serve goroutine unblocks (idempotent, close errors ignored)
			if conn != nil {
				_ = conn.Close()
			}
		}(router.h3Server, router.h3Conn)
	}

	// Stop TLS redirect server
	if router.tlsRedirectStop != nil {
		wg.Add(1)
		go func(ch chan bool) {
			defer wg.Done()
			ch <- true
		}(router.tlsRedirectStop)
	}

	// Stop all secondary listening servers
	router.secondaryServerMutex.Lock()
	for addr, stopChan := range router.secondaryStopChans {
		wg.Add(1)
		go func(address string, ch chan bool) {
			defer wg.Done()
			ch <- true
			router.Option.Logger.PrintAndLog("dprouter", "Secondary listener on "+address+" stopped", nil)
		}(addr, stopChan)
	}
	router.secondaryServerMutex.Unlock()

	// Stop rate limiter ticker if exists
	if router.rateLimterStop != nil {
		wg.Add(1)
		go func(ch chan bool) {
			defer wg.Done()
			ch <- true
		}(router.rateLimterStop)
	}

	// Wait for all shutdown goroutines to finish
	wg.Wait()
	// Clear server references
	router.server = nil
	router.tlsListener = nil
	router.tlsRedirectStop = nil
	router.rateLimterStop = nil
	router.h3Server = nil
	router.h3Conn = nil

	router.secondaryServerMutex.Lock()
	router.secondaryServers = make(map[string]*http.Server)
	router.secondaryStopChans = make(map[string]chan bool)
	router.secondaryServerMutex.Unlock()

	router.Running = false

	router.Option.Logger.PrintAndLog("dprouter", "Proxy service stopped successfully", nil)

	return nil
}

// Restart safely restarts the proxy server
func (router *Router) Restart() error {
	if router.restarting {
		// Already restarting
		return errors.New("proxy server is restarting in progress")
	}
	router.restarting = true
	defer func() {
		router.restarting = false
	}()
	if router.Running {

		router.Option.Logger.PrintAndLog("dprouter", "Restarting proxy server...", nil)
		if err := router.StopProxyService(); err != nil {
			return err
		}
		// Ensure ports are released
		time.Sleep(200 * time.Millisecond)
	}

	if err := router.StartProxyService(); err != nil {
		router.Option.Logger.PrintAndLog("dprouter", "Failed to restart proxy server", err)
		return err
	}

	router.Option.Logger.PrintAndLog("dprouter", "Proxy server restarted successfully", nil)
	return nil
}

/*
	Check if a given request is accessed via a proxied subdomain
*/

func (router *Router) IsProxiedSubdomain(r *http.Request) bool {
	hostname := r.Header.Get("X-Forwarded-Host")
	if hostname == "" {
		hostname = r.Host
	}
	hostname = strings.Split(hostname, ":")[0]
	subdEndpoint := router.GetProxyEndpointFromHostname(hostname)
	return subdEndpoint != nil
}

/*
Load routing from RP
*/
func (router *Router) LoadProxy(matchingDomain string) (*ProxyEndpoint, error) {
	var targetProxyEndpoint *ProxyEndpoint
	router.ProxyEndpoints.Range(func(key, value any) bool {
		key, ok := key.(string)
		if !ok {
			return true
		}
		v, ok := value.(*ProxyEndpoint)
		if !ok {
			return true
		}

		if key == strings.ToLower(matchingDomain) {
			targetProxyEndpoint = v
		}
		return true
	})

	if targetProxyEndpoint == nil {
		return nil, errors.New("target routing rule not found")
	}

	return targetProxyEndpoint, nil
}

// Deep copy a proxy endpoint, excluding runtime paramters
func CopyEndpoint(endpoint *ProxyEndpoint) *ProxyEndpoint {
	js, _ := json.Marshal(endpoint)
	newProxyEndpoint := ProxyEndpoint{}
	err := json.Unmarshal(js, &newProxyEndpoint)
	if err != nil {
		return nil
	}
	// Initialize the exploit detector for the copied endpoint
	newProxyEndpoint.InitializeExploitDetector()
	return &newProxyEndpoint
}

func (r *Router) GetProxyEndpointsAsMap() map[string]*ProxyEndpoint {
	m := make(map[string]*ProxyEndpoint)
	r.ProxyEndpoints.Range(func(key, value any) bool {
		k, ok := key.(string)
		if !ok {
			return true
		}
		v, ok := value.(*ProxyEndpoint)
		if !ok {
			return true
		}
		m[k] = v
		return true
	})
	return m
}

// GetCommonListeningPorts extracts all unique listening ports from proxy endpoints
// Returns a map where keys are listening addresses (e.g., ":8080", "192.168.1.1:8080")
// and values are lists of domains using that port
func (r *Router) GetCommonListeningPorts() map[string][]string {
	portMap := make(map[string][]string)

	r.ProxyEndpoints.Range(func(key, value any) bool {
		domain, ok := key.(string)
		if !ok {
			return true
		}
		endpoint, ok := value.(*ProxyEndpoint)
		if !ok {
			return true
		}

		// Skip disabled endpoints
		if endpoint.Disabled {
			return true
		}

		// Add listening ports for this endpoint
		if endpoint.ListeningPorts != nil {
			for _, port := range endpoint.ListeningPorts {
				port = strings.TrimSpace(port)
				if port != "" {
					portMap[port] = append(portMap[port], domain)
				}
			}
		}

		return true
	})

	return portMap
}
