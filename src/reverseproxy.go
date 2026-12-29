package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/dynamicproxy/permissionpolicy"
	"imuslab.com/zoraxy/mod/dynamicproxy/rewrite"
	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/tlscert"
	"imuslab.com/zoraxy/mod/uptime"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	// Todo: Move to dedicated module and def files
	EXCEPTION_TYPE_PATH = 0x00
	EXCEPTION_TYPE_IP   = 0x01
)

var dynamicProxyRouter *dynamicproxy.Router

type globalProxyTimeoutSettings struct {
	ReadHeaderTimeout int `json:"readHeaderTimeout"`
	WriteTimeout      int `json:"writeTimeout"`
	IdleTimeout       int `json:"idleTimeout"`
}

// parseCaptchaConfigFromRequest extracts and parses CAPTCHA configuration from POST request parameters
func parseCaptchaConfigFromRequest(r *http.Request) (*dynamicproxy.CaptchaConfig, error) {
	requireCaptcha, _ := utils.PostBool(r, "captcha")
	if !requireCaptcha {
		return nil, nil
	}

	captchaProviderStr, _ := utils.PostPara(r, "captchaProvider")
	captchaSiteKey, _ := utils.PostPara(r, "captchaSiteKey")
	captchaSecretKey, _ := utils.PostPara(r, "captchaSecretKey")
	captchaSessionDurationStr, _ := utils.PostPara(r, "captchaSessionDuration")
	captchaRecaptchaVersion, _ := utils.PostPara(r, "captchaRecaptchaVersion")
	captchaRecaptchaScoreStr, _ := utils.PostPara(r, "captchaRecaptchaScore")
	captchaPathPrefixesStr, _ := utils.PostPara(r, "captchaPathPrefixes")

	captchaProvider := 0
	if captchaProviderStr != "" {
		captchaProvider, _ = strconv.Atoi(captchaProviderStr)
	}

	captchaSessionDuration := 3600
	if captchaSessionDurationStr != "" {
		captchaSessionDuration, _ = strconv.Atoi(captchaSessionDurationStr)
	}

	captchaRecaptchaScore := 0.5
	if captchaRecaptchaScoreStr != "" {
		captchaRecaptchaScore, _ = strconv.ParseFloat(captchaRecaptchaScoreStr, 64)
	}

	if captchaRecaptchaVersion == "" {
		captchaRecaptchaVersion = "v2"
	}

	protectedPathPrefixes := []string{}
	for _, thisPath := range strings.FieldsFunc(captchaPathPrefixesStr, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		normalizedPath := strings.TrimSpace(thisPath)
		if normalizedPath == "" {
			continue
		}

		if !strings.HasPrefix(normalizedPath, "/") {
			normalizedPath = "/" + normalizedPath
		}

		if normalizedPath != "/" {
			normalizedPath = strings.TrimSuffix(normalizedPath, "/")
		}

		protectedPathPrefixes = append(protectedPathPrefixes, normalizedPath)
	}

	return &dynamicproxy.CaptchaConfig{
		Provider:              dynamicproxy.CaptchaProvider(captchaProvider),
		SiteKey:               captchaSiteKey,
		SecretKey:             captchaSecretKey,
		SessionDuration:       captchaSessionDuration,
		RecaptchaVersion:      captchaRecaptchaVersion,
		RecaptchaScore:        captchaRecaptchaScore,
		ProtectedPathPrefixes: protectedPathPrefixes,
	}, nil
}

// Add user customizable reverse proxy
func ReverseProxyInit() {
	/*
		Load Reverse Proxy Ingress Settings
	*/
	inboundPort := *defaultInboundPort
	autoStartReverseProxy := *defaultEnableInboundTraffic
	if sysdb.KeyExists("settings", "inbound") {
		// Read settings from database
		if err := sysdb.Read("settings", "inbound", &inboundPort); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
		}
		if netutils.CheckIfPortOccupied(inboundPort) {
			autoStartReverseProxy = false
			SystemWideLogger.Println("Inbound port ", inboundPort, " is occupied. Change the listening port in the webmin panel and press \"Start Service\" to start reverse proxy service")
		} else {
			SystemWideLogger.Println("Serving inbound port ", inboundPort)
		}
	} else {
		// Default port
		if netutils.CheckIfPortOccupied(inboundPort) {
			autoStartReverseProxy = false
			SystemWideLogger.Println("Port 443 is occupied. Change the listening port in the webmin panel and press \"Start Service\" to start reverse proxy service")
		}
		SystemWideLogger.Println("Inbound port not set. Using default (443)")
	}

	useTls := true
	if err := sysdb.Read("settings", "usetls", &useTls); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if useTls {
		SystemWideLogger.Println("TLS mode enabled. Serving proxy request with TLS")
	} else {
		SystemWideLogger.Println("TLS mode disabled. Serving proxy request with plain http")
	}

	minTLSVersion := "1.2" // default
	if err := sysdb.Read("settings", "minTLSVersion", &minTLSVersion); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	SystemWideLogger.Println("Minimum TLS version set to v" + minTLSVersion)

	tlsCipherProfile := dynamicproxy.TlsCipherProfileDefault // default
	if err := sysdb.Read("settings", "tlsCipherProfile", &tlsCipherProfile); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	SystemWideLogger.Println("TLS cipher profile set to " + tlsCipherProfile)

	developmentMode := false
	if err := sysdb.Read("settings", "devMode", &developmentMode); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if developmentMode {
		SystemWideLogger.Println("Development mode enabled. Using no-store Cache Control policy")
	} else {
		SystemWideLogger.Println("Development mode disabled. Proxying with default Cache Control policy")
	}

	useProxyProtocol := false
	if err := sysdb.Read("settings", "useProxyProtocol", &useProxyProtocol); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if useProxyProtocol {
		SystemWideLogger.Println("PROXY protocol support enabled (experimental)")
	} else {
		SystemWideLogger.Println("PROXY protocol support disabled")
	}

	readHeaderTimeout := *proxyReadHeaderTimeout
	writeTimeout := *proxyWriteTimeout
	idleTimeout := *proxyIdleTimeout
	if err := sysdb.Read("settings", "readHeaderTimeout", &readHeaderTimeout); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if err := sysdb.Read("settings", "writeTimeout", &writeTimeout); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if err := sysdb.Read("settings", "idleTimeout", &idleTimeout); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	SystemWideLogger.Println("Proxy timeout settings loaded. Read header: " + strconv.Itoa(readHeaderTimeout) + "s, Write: " + strconv.Itoa(writeTimeout) + "s, Idle: " + strconv.Itoa(idleTimeout) + "s")

	// The tuning knobs stay flag only, they exist for diagnosing HTTP/2 issues.
	// The off switch is persisted as it doubles as a user facing workaround.
	disableHttp2 := *proxyDisableHttp2
	if err := sysdb.Read("settings", "disableHttp2", &disableHttp2); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}

	enableQuic := false
	if err := sysdb.Read("settings", "enableQuic", &enableQuic); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if enableQuic {
		SystemWideLogger.Println("HTTP/3 (QUIC) listener enabled (experimental)")
	} else {
		SystemWideLogger.Println("HTTP/3 (QUIC) listener disabled")
	}

	listenOnPort80 := true
	forceHttpsRedirect := true
	if err := sysdb.Read("settings", "listenP80", &listenOnPort80); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}
	if err := sysdb.Read("settings", "redirect", &forceHttpsRedirect); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to read reverse proxy setting", err)
	}

	listenOnPort80 = listenOnPort80 && !netutils.CheckIfPortOccupied(80)

	if listenOnPort80 {
		SystemWideLogger.Println("Port 80 listener enabled")
		if forceHttpsRedirect {
			SystemWideLogger.Println("Force HTTPS mode enabled")
		} else {
			SystemWideLogger.Println("Force HTTPS mode disabled")
		}
	} else {
		SystemWideLogger.Println("Port 80 listener disabled")
	}

	/*
		Create a new proxy object
		The DynamicProxy is the parent of all reverse proxy handlers,
		use for managemening and provide functions to access proxy handlers
	*/

	dprouter, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{
		HostUUID:           nodeUUID,
		HostVersion:        SYSTEM_VERSION,
		Port:               inboundPort,
		UseTls:             useTls,
		MinTLSVersion:      minTlsVersionStringToUint16(minTLSVersion),
		TlsCipherProfile:   tlsCipherProfile,
		NoCache:            developmentMode,
		ListenOnPort80:     listenOnPort80,
		ForceHttpsRedirect: forceHttpsRedirect,
		UseProxyProtocol:   useProxyProtocol,
		/* Routing Service Managers */
		TlsManager:          tlsCertManager,
		MTLSManager:         mtlsManager,
		RedirectRuleTable:   redirectTable,
		GeodbStore:          geodbStore,
		StatisticCollector:  statisticCollector,
		WebDirectory:        *path_webserver,
		ErrorPageManager:    errorPageManager,
		AccessController:    accessController,
		ForwardAuthRouter:   forwardAuthRouter,
		OAuth2Router:        oauth2Router,
		ZorxAuthAgentRouter: zorxAuthRouter,
		LoadBalancer:        loadBalancer,
		PluginManager:       pluginManager,
		/* Timeouts */
		ReadHeaderTimeout: int64(readHeaderTimeout),
		WriteTimeout:      int64(writeTimeout),
		IdleTimeout:       int64(idleTimeout),
		/* HTTP/2 */
		DisableHttp2:                    disableHttp2,
		H2MaxConcurrentStreams:          int(*proxyH2MaxStreams),
		H2MaxReceiveBufferPerConnection: int(*proxyH2ConnBufferSize),
		H2MaxReceiveBufferPerStream:     int(*proxyH2StreamBufferSize),
		/* HTTP/3 (QUIC) */
		EnableH3:               enableQuic,
		H3MaxConcurrentStreams: uint32(*proxyH3MaxStreams),
		/* Utilities */
		DevelopmentMode: *development_build,
		Logger:          SystemWideLogger,
	})
	if err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Unable to create dynamic proxy router", err)
		return
	}

	dynamicProxyRouter = dprouter

	// Let the ZorxAuth gateway check that a login redirect points to a protected host
	zorxAuthRouter.SetHostResolver(dynamicProxyRouter.IsZorxAuthProtectedHost)

	/*

		Load all conf from files

	*/
	confs, _ := filepath.Glob(CONF_HTTP_PROXY + "/*.config")
	for _, conf := range confs {
		err := LoadReverseProxyConfig(conf)
		if err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to load config file: "+filepath.Base(conf), err)
			continue
		}
	}

	if dynamicProxyRouter.Root == nil {
		// Root config not set (new deployment?), use internal static web server as root
		defaultRootRouter, err := GetDefaultRootConfig()
		if err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to generate default root routing", err)
			return
		}
		if err := dynamicProxyRouter.SetProxyRouteAsRoot(defaultRootRouter); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to set default root route", err)
		}
	}

	// The rule folder has been read; a reload from disk may run from now on
	proxyRulesLoaded.Store(true)

	// Start Service
	// Not sure why but delay must be added if you have another
	// reverse proxy server in front of this service
	if autoStartReverseProxy {
		time.Sleep(300 * time.Millisecond)
		if err := dynamicProxyRouter.StartProxyService(); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to start proxy service", err)
		}
		SystemWideLogger.Println("Dynamic Reverse Proxy service started")
	}

	// Add all proxy services to uptime monitor
	// Create a uptime monitor service
	go func() {
		// This must be done in go routine to prevent blocking on system startup
		uptimeMonitor, _ = uptime.NewUptimeMonitor(&uptime.Config{
			Targets:           GetUptimeTargetsFromReverseProxyRules(dynamicProxyRouter),
			Interval:          300,                                // 5 minutes
			MaxRecordsStore:   288,                                // 1 day
			OnlineStateNotify: loadBalancer.NotifyHostOnlineState, // Notify the load balancer for online state
			Logger:            SystemWideLogger,                   // Logger
			Verbal:            *development_build,                 // Enable verbose logging in dev mode
		})

		SystemWideLogger.Println("Uptime Monitor background service started")
	}()
}

// Toggle the reverse proxy service on and off
func ReverseProxyHandleOnOff(w http.ResponseWriter, r *http.Request) {
	enable, err := utils.PostBool(r, "enable")
	if err != nil {
		utils.SendErrorResponse(w, "enable not defined")
		return
	}

	if enable {
		err := dynamicProxyRouter.StartProxyService()
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	} else {
		// Check if it is loopback
		if dynamicProxyRouter.IsProxiedSubdomain(r) {
			// Loopback routing. Turning it off will make the user lost control
			// of the whole system. Do not allow shutdown
			utils.SendErrorResponse(w, "Unable to shutdown in loopback rp mode. Remove proxy rules for management interface and retry.")
			return
		}

		err := dynamicProxyRouter.StopProxyService()
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	}

	utils.SendOK(w)
}

// parseUptimeAdvancedParams reads the optional uptime monitor method, interval (seconds)
// and max record count from the request. Invalid values fall back to defaults (empty / 0).
func parseUptimeAdvancedParams(r *http.Request) (string, int, int) {
	method, _ := utils.PostPara(r, "utmMethod")
	method = strings.ToUpper(strings.TrimSpace(method))
	if method != "HEAD" && method != "OPTIONS" {
		method = "GET"
	}
	interval := 0
	if v, _ := utils.PostPara(r, "utmInterval"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			interval = n
			if interval < 10 {
				interval = 10
			}
			if interval > 86400 {
				interval = 86400
			}
		}
	}
	maxRecords := 0
	if v, _ := utils.PostPara(r, "utmMaxRecords"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			maxRecords = n
			if maxRecords > 10000 {
				maxRecords = 10000
			}
		}
	}
	return method, interval, maxRecords
}

func isValidPluginProxyHostname(hostname string) bool {
	// The default site's configuration is stored in root.config.
	return hostname != "" && !strings.ContainsAny(hostname, `/\`) && !strings.EqualFold(hostname, "root")
}

func ReverseProxyHandleAddEndpoint(w http.ResponseWriter, r *http.Request) {
	pluginRequest := auth.IsPluginAPIRequest(r)
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}
	if pluginRequest && eptype != "host" {
		utils.SendErrorResponse(w, "Plugin API can only create host proxy rules")
		return
	}

	endpoint, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "endpoint not defined")
		return
	}

	endpoint = strings.TrimSpace(endpoint)

	useTLS, _ := utils.PostBool(r, "tls")

	// Bypass global TLS value / allow direct access from port 80?
	useBypassGlobalTLS, err := utils.PostBool(r, "bypassGlobalTLS")
	if err != nil {
		useBypassGlobalTLS = false
	}

	// Allow HTTP CONNECT tunneling to the configured upstream (disabled by default)
	enableConnectSupport, _ := utils.PostBool(r, "enableConnectSupport")

	enableUpgradeForwarding, _ := utils.PostBool(r, "enableUpgradeForwarding")

	// Enable uptime monitor?
	enableUtm, err := utils.PostBool(r, "enableUtm")
	if err != nil {
		enableUtm = true
	}

	// Custom URI used by the uptime monitor health check (optional)
	utmURI, _ := utils.PostPara(r, "utmURI")
	utmURI = strings.TrimSpace(utmURI)
	utmMethod, utmInterval, utmMaxRecords := parseUptimeAdvancedParams(r)

	// Disable logging?
	disableLog, _ := utils.PostBool(r, "disableLog")
	disableErrorRequestLogging, _ := utils.PostBool(r, "dErrorLogging")
	disableSuccRequestLogging, _ := utils.PostBool(r, "dSuccLogging")

	// Disable statistic collection
	disableStatisticCollection, _ := utils.PostBool(r, "dStatisticCollection")
	disableErrorStatistic, _ := utils.PostBool(r, "dErrorStatistic")
	disableSuccStatistic, _ := utils.PostBool(r, "dSuccStatistic")

	// Compatibility options of the upstream connection
	disableChunkedEncoding, _ := utils.PostBool(r, "dChunkedEnc")
	forceHTTP11, _ := utils.PostBool(r, "forceHTTP11")

	// Enable TLS validation?
	skipTlsValidation, _ := utils.PostBool(r, "tlsval")

	// Get access rule ID
	accessRuleID, _ := utils.PostPara(r, "access")
	if accessRuleID == "" {
		accessRuleID = "default"
	}
	if !accessController.AccessRuleExists(accessRuleID) {
		utils.SendErrorResponse(w, "invalid access rule ID selected")
		return
	}

	// Authentication provider, "bauth" is used if it is not given
	authMethod := dynamicproxy.AuthMethodNone
	if requireBasicAuth, _ := utils.PostBool(r, "bauth"); requireBasicAuth {
		authMethod = dynamicproxy.AuthMethodBasic
	}
	if authProviderStr, _ := utils.PostPara(r, "authprovider"); authProviderStr != "" {
		authProviderType, err := strconv.Atoi(authProviderStr)
		if err != nil || authProviderType < int(dynamicproxy.AuthMethodNone) || authProviderType > int(dynamicproxy.AuthMethodZorxAuth) {
			utils.SendErrorResponse(w, "invalid auth provider type")
			return
		}
		authMethod = dynamicproxy.AuthMethod(authProviderType)
	}

	// Use sticky session?
	useStickySession, _ := utils.PostBool(r, "stickysess")

	// Require Rate Limiting?
	requireRateLimit := false
	proxyRateLimit := 1000

	requireRateLimit, err = utils.PostBool(r, "rate")
	if err != nil {
		requireRateLimit = false
	}
	if requireRateLimit {
		proxyRateLimit, err = utils.PostInt(r, "ratenum")
		if err != nil {
			proxyRateLimit = 0
		}
		if err != nil {
			utils.SendErrorResponse(w, "invalid rate limit number")
			return
		}
		if proxyRateLimit <= 0 {
			utils.SendErrorResponse(w, "rate limit number must be greater than 0")
			return
		}
	}

	// CAPTCHA Gating
	captchaConfig, err := parseCaptchaConfigFromRequest(r)
	if err != nil {
		utils.SendErrorResponse(w, "failed to parse CAPTCHA config: "+err.Error())
		return
	}
	requireCaptcha := captchaConfig != nil

	// Bypass WebSocket Origin Check
	bypassWebsocketOriginCheck, _ := utils.PostBool(r, "bpwsorg")

	// Parse the basic auth to correct structure
	cred, _ := utils.PostPara(r, "cred")
	basicAuthCredentials := []*dynamicproxy.BasicAuthCredentials{}
	if authMethod == dynamicproxy.AuthMethodBasic {
		// Users without a password reuse the one in this proxy rule
		templateUsers := []*dynamicproxy.BasicAuthCredentials{}
		if credTemplate, _ := utils.PostPara(r, "credTemplate"); credTemplate != "" {
			templateRule, err := dynamicProxyRouter.LoadProxy(credTemplate)
			if err != nil {
				utils.SendErrorResponse(w, "proxy rule to copy the credentials from not found")
				return
			}
			if templateRule.AuthenticationProvider != nil {
				templateUsers = templateRule.AuthenticationProvider.BasicAuthCredentials
			}
		}
		basicAuthCredentials, err = parseNewRuleCredentials(cred, templateUsers)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	}

	tagStr, _ := utils.PostPara(r, "tags")
	tags := []string{}
	if tagStr != "" {
		tags = strings.Split(tagStr, ",")
		for i := range tags {
			tags[i] = strings.TrimSpace(tags[i])
		}
	}
	// Remove empty tags
	filteredTags := []string{}
	for _, tag := range tags {
		if tag != "" {
			filteredTags = append(filteredTags, tag)
		}
	}
	tags = filteredTags

	// Exploit prevention settings
	blockCommonExploits, _ := utils.PostBool(r, "blockCommonExploits")
	blockAICrawlers, _ := utils.PostBool(r, "blockAICrawlers")
	mitigationActionStr, _ := utils.PostPara(r, "mitigationAction")
	mitigationAction := 0
	if mitigationActionStr != "" {
		mitigationAction, _ = strconv.Atoi(mitigationActionStr)
	}

	// Allowed HTTP methods, empty to allow all methods
	allowedMethodsStr, _ := utils.PostPara(r, "allowedMethods")
	allowedMethods, err := dynamicproxy.ParseAllowedMethods(allowedMethodsStr)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// WebSocket options
	disableWebSocket, _ := utils.PostBool(r, "disableWebSocket")
	websocketTimeoutStr, _ := utils.PostPara(r, "websocketTimeout")
	websocketTimeout, _ := strconv.ParseInt(websocketTimeoutStr, 10, 64)
	if websocketTimeout < 0 {
		websocketTimeout = 0
	}
	// Refresh timeout on activity is on for new rules unless explicitly turned off
	enableTimeoutRefreshOnActivity := true
	if value, err := utils.PostBool(r, "enableTimeoutRefreshOnActivity"); err == nil {
		enableTimeoutRefreshOnActivity = value
	}
	// Raw byte forwarding is on for new rules unless explicitly turned off
	enableWebsocketRawForwarding := true
	if value, err := utils.PostBool(r, "enableWebsocketRawForwarding"); err == nil {
		enableWebsocketRawForwarding = value
	}

	var proxyEndpointCreated *dynamicproxy.ProxyEndpoint
	switch eptype {
	case "host":
		rootOrMatchingDomain, err := utils.PostPara(r, "rootname")
		if err != nil {
			utils.SendErrorResponse(w, "hostname not defined")
			return
		}
		rootOrMatchingDomain = strings.TrimSpace(rootOrMatchingDomain)

		// Check if it contains ",", if yes, split the remainings as alias
		aliasHostnames := []string{}
		if strings.Contains(rootOrMatchingDomain, ",") {
			matchingDomains := strings.Split(rootOrMatchingDomain, ",")
			if len(matchingDomains) > 1 {
				rootOrMatchingDomain = strings.TrimSpace(matchingDomains[0])
				for _, aliasHostname := range matchingDomains[1:] {
					// Filter out any space
					aliasHostnames = append(aliasHostnames, strings.TrimSpace(aliasHostname))
				}
			}
		}
		if pluginRequest {
			rootOrMatchingDomain = strings.TrimSpace(rootOrMatchingDomain)
			if !isValidPluginProxyHostname(rootOrMatchingDomain) {
				utils.SendErrorResponse(w, "invalid or reserved hostname")
				return
			}
		}

		// Adding a rule with a hostname in use would replace or shadow the existing rule
		for _, hostname := range append([]string{rootOrMatchingDomain}, aliasHostnames...) {
			if hostname == "" {
				continue
			}
			if existingRule := dynamicProxyRouter.GetProxyEndpointUsingHostname(hostname); existingRule != nil {
				errMsg := hostname + " is already used by another proxy rule"
				if !strings.EqualFold(existingRule.RootOrMatchingDomain, hostname) {
					errMsg += " (" + existingRule.RootOrMatchingDomain + ")"
				}
				utils.SendErrorResponse(w, errMsg)
				return
			}
		}

		// Primary upstream
		primaryUpstream := loadbalance.Upstream{
			OriginIpOrDomain:         endpoint,
			RequireTLS:               useTLS,
			SkipCertValidations:      skipTlsValidation,
			SkipWebSocketOriginCheck: bypassWebsocketOriginCheck,
			Weight:                   1,
		}
		if weight, err := utils.PostInt(r, "weight"); err == nil && weight >= 0 {
			primaryUpstream.Weight = weight
		}
		if maxConn, err := utils.PostInt(r, "maxconn"); err == nil && maxConn >= 0 {
			primaryUpstream.MaxConn = maxConn
		}
		if respTimeout, err := utils.PostInt(r, "respt"); err == nil && respTimeout >= 0 {
			primaryUpstream.RespTimeout = int64(respTimeout)
		}
		primaryUpstream.DisableKeepAlive, _ = utils.PostBool(r, "nokeepalive")

		// Structured options, sent as JSON. Use the default value for those not given
		activeOrigins := []*loadbalance.Upstream{&primaryUpstream}
		inactiveOrigins := []*loadbalance.Upstream{}
		if upstreamsJSON, _ := utils.PostPara(r, "upstreams"); upstreamsJSON != "" {
			extraOrigins, disabledOrigins, err := parseNewRuleUpstreams(upstreamsJSON, endpoint)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
			activeOrigins = append(activeOrigins, extraOrigins...)
			inactiveOrigins = disabledOrigins
		}

		listeningPorts := []string{}
		if portsJSON, _ := utils.PostPara(r, "listeningPorts"); portsJSON != "" {
			listeningPorts, err = parseListeningPorts(portsJSON)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
		}

		virtualDirectories := []*dynamicproxy.VirtualDirectoryEndpoint{}
		if vdirsJSON, _ := utils.PostPara(r, "vdirs"); vdirsJSON != "" {
			virtualDirectories, err = parseNewRuleVdirs(vdirsJSON)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
		}

		headerRewriteRules := dynamicproxy.GetDefaultHeaderRewriteRules()
		if headersJSON, _ := utils.PostPara(r, "headerRules"); headersJSON != "" {
			headerRewriteRules, err = parseNewRuleHeaders(headersJSON)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
		}
		enableWebsocketCustomHeaders, _ := utils.PostBool(r, "wsCustomHeaders")

		tlsOptions := tlscert.GetDefaultHostSpecificTlsBehavior()
		if tlsJSON, _ := utils.PostPara(r, "tlsConfig"); tlsJSON != "" {
			tlsOptions, err = parseNewRuleTlsOptions(tlsJSON)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
		}

		// Generate the authentication provider
		thisAuthenticationProvider := dynamicproxy.AuthenticationProvider{
			AuthMethod:              authMethod,
			BasicAuthCredentials:    basicAuthCredentials,
			BasicAuthExceptionRules: []*dynamicproxy.BasicAuthExceptionRule{},
		}
		if rulesJSON, _ := utils.PostPara(r, "basicAuthExceptions"); rulesJSON != "" {
			thisAuthenticationProvider.BasicAuthExceptionRules, err = parseNewRuleBasicAuthExceptions(rulesJSON)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
		}
		if rulesJSON, _ := utils.PostPara(r, "ssoExceptions"); rulesJSON != "" {
			thisAuthenticationProvider.ZorxAuthExceptionRules, err = parseNewRuleSSOExceptions(rulesJSON)
			if err != nil {
				utils.SendErrorResponse(w, err.Error())
				return
			}
		}

		// Generate a proxy endpoint object
		thisProxyEndpoint := dynamicproxy.ProxyEndpoint{
			//I/O
			ProxyType:            dynamicproxy.ProxyTypeHost,
			RootOrMatchingDomain: rootOrMatchingDomain,
			MatchingDomainAlias:  aliasHostnames,
			ActiveOrigins:        activeOrigins,
			InactiveOrigins:      inactiveOrigins,
			UseStickySession:     useStickySession,
			ListeningPorts:       listeningPorts,

			// TLS
			BypassGlobalTLS:      useBypassGlobalTLS,
			EnableConnectSupport: enableConnectSupport,

			// Generic HTTP protocol upgrade
			EnableUpgradeForwarding: enableUpgradeForwarding,

			AccessFilterUUID: accessRuleID,
			TlsOptions:       tlsOptions,

			// VDir
			VirtualDirectories: virtualDirectories,

			// Auth
			AuthenticationProvider: &thisAuthenticationProvider,

			// Header Rewrite
			HeaderRewriteRules:           headerRewriteRules,
			EnableWebsocketCustomHeaders: enableWebsocketCustomHeaders,

			// Default Site
			DefaultSiteOption: 0,
			DefaultSiteValue:  "",
			// Rate Limit
			RequireRateLimit: requireRateLimit,
			RateLimit:        int64(proxyRateLimit),
			// CAPTCHA Gating
			RequireCaptcha: requireCaptcha,
			CaptchaConfig:  captchaConfig,

			Tags: tags,
			// Uptime Monitor
			DisableUptimeMonitor:    !enableUtm,
			UptimeMonitorURI:        utmURI,
			UptimeMonitorMethod:     utmMethod,
			UptimeMonitorInterval:   utmInterval,
			UptimeMonitorMaxRecords: utmMaxRecords,
			DisableAutoFallback:     false, // Default to false for new endpoints

			// Upstream compatibility
			DisableChunkedTransferEncoding: disableChunkedEncoding,
			ForceHTTP11:                    forceHTTP11,

			// Logger
			DisableLogging:             disableLog,
			DisableErrorRequestLogging: disableErrorRequestLogging,
			DisableSuccRequestLogging:  disableSuccRequestLogging,

			// Statistic
			DisableStatisticCollection: disableStatisticCollection,
			DisableErrorStatistic:      disableErrorStatistic,
			DisableSuccStatistic:       disableSuccStatistic,

			// Security and Exploit Prevention
			BlockCommonExploits: blockCommonExploits,
			BlockAICrawlers:     blockAICrawlers,
			MitigationAction:    mitigationAction,
			AllowedMethods:      allowedMethods,

			// WebSocket Options
			DisableWebSocket:               disableWebSocket,
			WebsocketTimeout:               websocketTimeout,
			EnableTimeoutRefreshOnActivity: enableTimeoutRefreshOnActivity,
			EnableWebsocketRawForwarding:   enableWebsocketRawForwarding,
		}

		preparedEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&thisProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, "unable to prepare proxy route to target endpoint: "+err.Error())
			return
		}

		if err := dynamicProxyRouter.AddProxyRouteToRuntime(preparedEndpoint); err != nil {
			if pluginRequest {
				utils.SendErrorResponse(w, "unable to activate proxy route: "+err.Error())
				return
			}
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
		}
		if len(listeningPorts) > 0 {
			dynamicProxyRouter.UpdateSecondaryListeners()
		}
		proxyEndpointCreated = &thisProxyEndpoint
	case "root":
		// Get the default site options and target
		dsOptString, err := utils.PostPara(r, "defaultSiteOpt")
		if err != nil {
			utils.SendErrorResponse(w, "default site action not defined")
			return
		}

		// ineffectual assignment
		// var defaultSiteOption int = 1
		opt, err := strconv.Atoi(dsOptString)
		if err != nil {
			utils.SendErrorResponse(w, "invalid default site option")
			return
		}

		defaultSiteOption := opt

		dsVal, err := utils.PostPara(r, "defaultSiteVal")
		if err != nil && (defaultSiteOption == 1 || defaultSiteOption == 2) {
			// Reverse proxy or redirect, must require value to be set
			utils.SendErrorResponse(w, "target not defined")
			return
		}

		// Write the root options to file
		rootRoutingEndpoint := dynamicproxy.ProxyEndpoint{
			ProxyType:            dynamicproxy.ProxyTypeRoot,
			RootOrMatchingDomain: "/",
			ActiveOrigins: []*loadbalance.Upstream{
				{
					OriginIpOrDomain:         endpoint,
					RequireTLS:               useTLS,
					SkipCertValidations:      true,
					SkipWebSocketOriginCheck: true,
					Weight:                   1,
				},
			},
			InactiveOrigins:   []*loadbalance.Upstream{},
			BypassGlobalTLS:   false,
			DefaultSiteOption: defaultSiteOption,
			DefaultSiteValue:  dsVal,
			RequireCaptcha:    requireCaptcha,
			CaptchaConfig:     captchaConfig,
		}
		preparedRootProxyRoute, err := dynamicProxyRouter.PrepareProxyRoute(&rootRoutingEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, "unable to prepare root routing: "+err.Error())
			return
		}

		err = dynamicProxyRouter.SetProxyRouteAsRoot(preparedRootProxyRoute)
		if err != nil {
			utils.SendErrorResponse(w, "unable to update default site: "+err.Error())
			return
		}
		proxyEndpointCreated = &rootRoutingEndpoint
	default:
		// Invalid eptype
		utils.SendErrorResponse(w, "invalid endpoint type")
		return
	}

	// Save the config to file
	err = SaveReverseProxyConfig(proxyEndpointCreated)
	if err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Unable to save new proxy rule to file", err)
		return
	}

	// Update utm if exists
	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

/*
ReverseProxyHandleEditEndpoint handles proxy endpoint edit
(host only, for root use Default Site page to edit)
This endpoint do not handle basic auth credential update.
The credential will be loaded from old config and reused
*/
func ReverseProxyHandleEditEndpoint(w http.ResponseWriter, r *http.Request) {
	rootNameOrMatchingDomain, err := utils.PostPara(r, "rootname")
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy rule not defined")
		return
	}

	useStickySession, _ := utils.PostBool(r, "ss")

	// Load bypass TLS option
	bypassGlobalTLS, _ := utils.PostBool(r, "bpgtls")

	// Allow HTTP CONNECT tunneling to the configured upstream (disabled by default)
	enableConnectSupport, _ := utils.PostBool(r, "enableConnectSupport")

	enableUpgradeForwarding, _ := utils.PostBool(r, "enableUpgradeForwarding")

	// Disable uptime monitor
	disbleUtm, err := utils.PostBool(r, "dutm")
	if err != nil {
		disbleUtm = false
	}

	// Custom URI used by the uptime monitor health check (optional)
	utmURI, _ := utils.PostPara(r, "utmURI")
	utmURI = strings.TrimSpace(utmURI)
	utmMethod, utmInterval, utmMaxRecords := parseUptimeAdvancedParams(r)

	// Auth Provider
	authProviderTypeStr, _ := utils.PostPara(r, "authprovider")
	if authProviderTypeStr == "" {
		authProviderTypeStr = "0"
	}

	authProviderType, err := strconv.Atoi(authProviderTypeStr)
	if err != nil {
		utils.SendErrorResponse(w, "Invalid auth provider type")
		return
	}

	// Rate Limiting?
	requireRateLimit, _ := utils.PostBool(r, "rate")
	rlnum, _ := utils.PostPara(r, "ratenum")
	if rlnum == "" {
		rlnum = "0"
	}
	proxyRateLimit, err := strconv.ParseInt(rlnum, 10, 64)
	if err != nil {
		utils.SendErrorResponse(w, "invalid rate limit number")
		return
	}

	if requireRateLimit && proxyRateLimit <= 0 {
		utils.SendErrorResponse(w, "rate limit number must be greater than 0")
		return
	} else if proxyRateLimit < 0 {
		proxyRateLimit = 1000
	}

	// CAPTCHA Gating
	captchaConfig, err := parseCaptchaConfigFromRequest(r)
	if err != nil {
		utils.SendErrorResponse(w, "failed to parse CAPTCHA config: "+err.Error())
		return
	}
	requireCaptcha := captchaConfig != nil

	// Disable chunked Encoding
	disableChunkedEncoding, _ := utils.PostBool(r, "dChunkedEnc")

	// Force HTTP/1.1
	forceHTTP11, _ := utils.PostBool(r, "forceHTTP11")

	// WebSocket options
	disableWebSocket, _ := utils.PostBool(r, "disableWebSocket")
	websocketTimeoutStr, _ := utils.PostPara(r, "websocketTimeout")
	websocketTimeout, _ := strconv.ParseInt(websocketTimeoutStr, 10, 64)
	if websocketTimeout < 0 {
		websocketTimeout = 0
	}
	enableTimeoutRefreshOnActivity, _ := utils.PostBool(r, "enableTimeoutRefreshOnActivity")
	enableWebsocketRawForwarding, rawForwardingErr := utils.PostBool(r, "enableWebsocketRawForwarding")

	// Disable logging
	disableLogging, _ := utils.PostBool(r, "dLogging")
	disableErrorRequestLogging, _ := utils.PostBool(r, "dErrorLogging")
	disableSuccRequestLogging, _ := utils.PostBool(r, "dSuccLogging")

	// Disable statistic collection
	disableStatisticCollection, _ := utils.PostBool(r, "dStatisticCollection")
	disableErrorStatistic, _ := utils.PostBool(r, "dErrorStatistic")
	disableSuccStatistic, _ := utils.PostBool(r, "dSuccStatistic")

	// Exploit Detection
	blockCommonExploits, _ := utils.PostBool(r, "blockCommonExploits")
	blockAICrawlers, _ := utils.PostBool(r, "blockAICrawlers")
	mitigationActionStr, _ := utils.PostPara(r, "mitigationAction")
	mitigationAction := 0
	if mitigationActionStr != "" {
		mitigationAction, _ = strconv.Atoi(mitigationActionStr)
	}

	// Allowed HTTP methods, empty to allow all methods. The list is only changed when
	// the parameter is sent, so API clients written before this option cannot clear it by accident
	var allowedMethods []dynamicproxy.HTTPMethod
	_, allowedMethodsSet := r.PostForm["allowedMethods"]
	if allowedMethodsSet {
		allowedMethods, err = dynamicproxy.ParseAllowedMethods(r.PostForm.Get("allowedMethods"))
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	}

	// Load the previous basic auth credentials from current proxy rules
	targetProxyEntry, err := dynamicProxyRouter.LoadProxy(rootNameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy config not found or could not be loaded")
		return
	}

	tagStr, _ := utils.PostPara(r, "tags")
	tags := []string{}
	if tagStr != "" {
		tags = strings.Split(tagStr, ",")
		for i := range tags {
			tags[i] = strings.TrimSpace(tags[i])
		}
	}

	// Generate a new proxyEndpoint from the new config
	newProxyEndpoint := dynamicproxy.CopyEndpoint(targetProxyEntry)
	newProxyEndpoint.BypassGlobalTLS = bypassGlobalTLS
	newProxyEndpoint.EnableConnectSupport = enableConnectSupport
	newProxyEndpoint.EnableUpgradeForwarding = enableUpgradeForwarding
	if newProxyEndpoint.AuthenticationProvider == nil {
		newProxyEndpoint.AuthenticationProvider = &dynamicproxy.AuthenticationProvider{
			AuthMethod:              dynamicproxy.AuthMethodNone,
			BasicAuthCredentials:    []*dynamicproxy.BasicAuthCredentials{},
			BasicAuthExceptionRules: []*dynamicproxy.BasicAuthExceptionRule{},
		}
	}
	switch authProviderType {
	case 1:
		newProxyEndpoint.AuthenticationProvider.AuthMethod = dynamicproxy.AuthMethodBasic
	case 2:
		newProxyEndpoint.AuthenticationProvider.AuthMethod = dynamicproxy.AuthMethodForward
	case 3:
		newProxyEndpoint.AuthenticationProvider.AuthMethod = dynamicproxy.AuthMethodOauth2
	case 4:
		newProxyEndpoint.AuthenticationProvider.AuthMethod = dynamicproxy.AuthMethodZorxAuth
	default:
		newProxyEndpoint.AuthenticationProvider.AuthMethod = dynamicproxy.AuthMethodNone
	}

	disableAutoFallback, _ := utils.PostBool(r, "dAutoFallback")

	newProxyEndpoint.RequireRateLimit = requireRateLimit
	newProxyEndpoint.RateLimit = proxyRateLimit
	newProxyEndpoint.RequireCaptcha = requireCaptcha
	newProxyEndpoint.CaptchaConfig = captchaConfig
	newProxyEndpoint.UseStickySession = useStickySession
	newProxyEndpoint.DisableUptimeMonitor = disbleUtm
	newProxyEndpoint.UptimeMonitorURI = utmURI
	newProxyEndpoint.UptimeMonitorMethod = utmMethod
	newProxyEndpoint.UptimeMonitorInterval = utmInterval
	newProxyEndpoint.UptimeMonitorMaxRecords = utmMaxRecords
	newProxyEndpoint.DisableAutoFallback = disableAutoFallback
	newProxyEndpoint.DisableChunkedTransferEncoding = disableChunkedEncoding
	newProxyEndpoint.ForceHTTP11 = forceHTTP11
	newProxyEndpoint.DisableWebSocket = disableWebSocket
	newProxyEndpoint.WebsocketTimeout = websocketTimeout
	newProxyEndpoint.EnableTimeoutRefreshOnActivity = enableTimeoutRefreshOnActivity
	if rawForwardingErr == nil {
		newProxyEndpoint.EnableWebsocketRawForwarding = enableWebsocketRawForwarding
	}
	newProxyEndpoint.DisableLogging = disableLogging
	newProxyEndpoint.DisableErrorRequestLogging = disableErrorRequestLogging
	newProxyEndpoint.DisableSuccRequestLogging = disableSuccRequestLogging
	newProxyEndpoint.DisableStatisticCollection = disableStatisticCollection
	newProxyEndpoint.DisableErrorStatistic = disableErrorStatistic
	newProxyEndpoint.DisableSuccStatistic = disableSuccStatistic
	newProxyEndpoint.BlockCommonExploits = blockCommonExploits
	newProxyEndpoint.BlockAICrawlers = blockAICrawlers
	newProxyEndpoint.MitigationAction = mitigationAction
	if allowedMethodsSet {
		newProxyEndpoint.AllowedMethods = allowedMethods
	}
	newProxyEndpoint.Tags = tags

	// Prepare to replace the current routing rule
	readyRoutingRule, err := dynamicProxyRouter.PrepareProxyRoute(newProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := targetProxyEntry.Remove(); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to remove target proxy endpoint", err)
	}
	loadBalancer.ResetSessions()
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyRoutingRule); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
	}

	// Save it to file
	if err := SaveReverseProxyConfig(newProxyEndpoint); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}

	// Update uptime monitor targets
	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

// ReverseProxyHandleSetTags handles updating only the tags of a proxy endpoint
func ReverseProxyHandleSetTags(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}

	rootNameOrMatchingDomain, err := utils.PostPara(r, "rootname")
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy rule not defined")
		return
	}

	targetProxyEntry, err := dynamicProxyRouter.LoadProxy(rootNameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy config not found or could not be loaded")
		return
	}

	tagStr, _ := utils.PostPara(r, "tags")
	tags := []string{}
	if tagStr != "" {
		tags = strings.Split(tagStr, ",")
		for i := range tags {
			tags[i] = strings.TrimSpace(tags[i])
		}
	}

	newProxyEndpoint := dynamicproxy.CopyEndpoint(targetProxyEntry)
	newProxyEndpoint.Tags = tags

	readyRoutingRule, err := dynamicProxyRouter.PrepareProxyRoute(newProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := targetProxyEntry.Remove(); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to remove target proxy endpoint", err)
	}
	loadBalancer.ResetSessions()
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyRoutingRule); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
	}

	if err := SaveReverseProxyConfig(newProxyEndpoint); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}

	utils.SendOK(w)
}

func ReverseProxyHandleAlias(w http.ResponseWriter, r *http.Request) {
	rootNameOrMatchingDomain, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	// No need to check for type as root (/) can be set to default route
	// and hence, you will not need alias

	// Load the previous alias from current proxy rules
	targetProxyEntry, err := dynamicProxyRouter.LoadProxy(rootNameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy config not found or could not be loaded")
		return
	}

	newAliasJSON, err := utils.PostPara(r, "alias")
	if err != nil {
		// No new set of alias given
		utils.SendErrorResponse(w, "new alias not given")
		return
	}

	// Write new alias to runtime and file
	newAlias := []string{}
	err = json.Unmarshal([]byte(newAliasJSON), &newAlias)
	if err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Unable to parse new alias list", err)
		utils.SendErrorResponse(w, "Invalid alias list given")
		return
	}

	// Set the current alias
	newProxyEndpoint := dynamicproxy.CopyEndpoint(targetProxyEntry)
	newProxyEndpoint.MatchingDomainAlias = newAlias

	// Prepare to replace the current routing rule
	readyRoutingRule, err := dynamicProxyRouter.PrepareProxyRoute(newProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := targetProxyEntry.Remove(); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to remove target proxy endpoint", err)
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyRoutingRule); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
	}

	// Save it to file
	err = SaveReverseProxyConfig(newProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, "Alias update failed")
		SystemWideLogger.PrintAndLog("proxy-config", "Unable to save alias update", err)
	}

	utils.SendOK(w)
}

func ReverseProxyHandleSetTlsConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}

	rootnameOrMatchingDomain, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	tlsConfig, err := utils.PostPara(r, "tlsConfig")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid TLS config given")
		return
	}

	tlsConfig = strings.TrimSpace(tlsConfig)
	if tlsConfig == "" {
		utils.SendErrorResponse(w, "TLS config cannot be empty")
		return
	}

	newTlsConfig := &tlscert.HostSpecificTlsBehavior{}
	err = json.Unmarshal([]byte(tlsConfig), newTlsConfig)
	if err != nil {
		utils.SendErrorResponse(w, "Invalid TLS config given: "+err.Error())
		return
	}

	// Load the target endpoint
	ept, err := dynamicProxyRouter.LoadProxy(rootnameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if newTlsConfig.PreferredCertificate == nil {
		// No update needed, reuse the current TLS config
		newTlsConfig.PreferredCertificate = ept.TlsOptions.PreferredCertificate
	}

	// The mTLS settings are managed by /api/mtls/setHostConfig, keep them untouched
	if ept.TlsOptions != nil {
		newTlsConfig.MTLSMode = ept.TlsOptions.MTLSMode
		newTlsConfig.MTLSCAs = ept.TlsOptions.MTLSCAs
		newTlsConfig.MTLSBypassAuth = ept.TlsOptions.MTLSBypassAuth
	}

	ept.TlsOptions = newTlsConfig

	// Prepare to replace the current routing rule
	readyRoutingRule, err := dynamicProxyRouter.PrepareProxyRoute(ept)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyRoutingRule); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
	}

	// Save it to file
	err = SaveReverseProxyConfig(ept)
	if err != nil {
		utils.SendErrorResponse(w, "Failed to save TLS config: "+err.Error())
		return
	}

	utils.SendOK(w)
}

func ReverseProxyHandleSetHostname(w http.ResponseWriter, r *http.Request) {
	pluginRequest := auth.IsPluginAPIRequest(r)
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}

	originalRootnameOrMatchingDomain, err := utils.PostPara(r, "oldHostname")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid original hostname given")
		return
	}

	newHostname, err := utils.PostPara(r, "newHostname")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid new hostname given")
		return
	}

	originalRootnameOrMatchingDomain = strings.TrimSpace(originalRootnameOrMatchingDomain)
	newHostname = strings.TrimSpace(newHostname)
	if newHostname == "/" {
		// Reserevd, reutrn error
		utils.SendErrorResponse(w, "Invalid new hostname: system reserved path")
		return
	}

	// Check if the endpoint already exists
	_, err = dynamicProxyRouter.LoadProxy(newHostname)
	if err == nil {
		// Endpoint already exists, return error
		utils.SendErrorResponse(w, "Endpoint with this hostname already exists")
		return
	}

	// Clone, edit the endpoint and remove the original one
	ept, err := dynamicProxyRouter.LoadProxy(originalRootnameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if pluginRequest {
		if ept.ProxyType != dynamicproxy.ProxyTypeHost {
			utils.SendErrorResponse(w, "Plugin API can only rename host proxy rules")
			return
		}
		if !isValidPluginProxyHostname(ept.RootOrMatchingDomain) || !isValidPluginProxyHostname(newHostname) {
			utils.SendErrorResponse(w, "invalid or reserved hostname")
			return
		}
		if dynamicProxyRouter.GetProxyEndpointUsingHostname(newHostname) != nil {
			utils.SendErrorResponse(w, "hostname already belongs to a proxy")
			return
		}
		originalRootnameOrMatchingDomain = ept.RootOrMatchingDomain
	}

	newEndpoint := ept.Clone()
	newEndpoint.RootOrMatchingDomain = newHostname

	// Prepare to replace the current routing rule
	readyRoutingRule, err := dynamicProxyRouter.PrepareProxyRoute(newEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Remove the old endpoint from runtime
	err = dynamicProxyRouter.RemoveProxyEndpointByRootname(originalRootnameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Remove the config from file
	err = RemoveReverseProxyConfig(originalRootnameOrMatchingDomain)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Add the new endpoint to runtime
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyRoutingRule); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to add proxy route to runtime", err)
	}

	// Save it to file
	if err := SaveReverseProxyConfig(newEndpoint); err != nil {
		if pluginRequest {
			utils.SendErrorResponse(w, "unable to save proxy configuration")
			return
		}
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}

	// Update uptime monitor targets
	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

func DeleteProxyEndpoint(w http.ResponseWriter, r *http.Request) {
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}
	if auth.IsPluginAPIRequest(r) {
		target, err := dynamicProxyRouter.LoadProxy(ep)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		if target.ProxyType != dynamicproxy.ProxyTypeHost {
			utils.SendErrorResponse(w, "Plugin API can only delete host proxy rules")
			return
		}
		if !isValidPluginProxyHostname(target.RootOrMatchingDomain) {
			utils.SendErrorResponse(w, "invalid or reserved hostname")
			return
		}
		ep = target.RootOrMatchingDomain
	}

	// Remove the config from runtime
	err = dynamicProxyRouter.RemoveProxyEndpointByRootname(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Remove the config from file
	err = RemoveReverseProxyConfig(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Update uptime monitor
	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

/*
Handle update request for basic auth credential
Require paramter: ep (Endpoint) and pytype (proxy Type)
if request with GET, the handler will return current credentials
on this endpoint by its username

if request is POST, the handler will write the results to proxy config
*/
func UpdateProxyBasicAuthCredentials(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ep, err := utils.GetPara(r, "ep")
		if err != nil {
			utils.SendErrorResponse(w, "Invalid ep given")
			return
		}

		// Load the target proxy object from router
		targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		usernames := []string{}
		for _, cred := range targetProxy.AuthenticationProvider.BasicAuthCredentials {
			usernames = append(usernames, cred.Username)
		}

		js, _ := json.Marshal(usernames)
		utils.SendJSONResponse(w, string(js))

	case http.MethodPost:
		// Write to target
		ep, err := utils.PostPara(r, "ep")
		if err != nil {
			utils.SendErrorResponse(w, "Invalid ep given")
			return
		}

		creds, err := utils.PostPara(r, "creds")
		if err != nil {
			utils.SendErrorResponse(w, "Invalid ptype given")
			return
		}

		// Load the target proxy object from router
		targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Try to marshal the content of creds into the suitable structure
		newCredentials := []*dynamicproxy.BasicAuthUnhashedCredentials{}
		err = json.Unmarshal([]byte(creds), &newCredentials)
		if err != nil {
			utils.SendErrorResponse(w, "Malformed credential data")
			return
		}

		// Merge the credentials into the original config
		// If a new username exists in old config with no pw given, keep the old pw hash
		// If a new username is found with new password, hash it and push to credential slice
		mergedCredentials := []*dynamicproxy.BasicAuthCredentials{}
		for _, credential := range newCredentials {
			if credential.Password == "" {
				// Check if exists in the old credential files
				keepUnchange := false
				for _, oldCredEntry := range targetProxy.AuthenticationProvider.BasicAuthCredentials {
					if oldCredEntry.Username == credential.Username {
						// Exists! Reuse the old hash
						mergedCredentials = append(mergedCredentials, &dynamicproxy.BasicAuthCredentials{
							Username:     oldCredEntry.Username,
							PasswordHash: oldCredEntry.PasswordHash,
						})
						keepUnchange = true
					}
				}

				if !keepUnchange {
					// This is a new username with no pw given
					utils.SendErrorResponse(w, "Access password for "+credential.Username+" is empty!")
					return
				}
			} else {
				// This username have given password
				mergedCredentials = append(mergedCredentials, &dynamicproxy.BasicAuthCredentials{
					Username:     credential.Username,
					PasswordHash: auth.Hash(credential.Password),
				})
			}
		}

		targetProxy.AuthenticationProvider.BasicAuthCredentials = mergedCredentials

		// Save it to file
		if err := SaveReverseProxyConfig(targetProxy); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
		}

		// Replace runtime configuration
		targetProxy.UpdateToRuntime()
		utils.SendOK(w)
	default:
		http.Error(w, "invalid usage", http.StatusMethodNotAllowed)
	}
}

// List, Update or Remove the exception paths for basic auth.
func ListProxyBasicAuthExceptionPaths(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}

	ep, err := utils.GetPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	// Load the target proxy object from router
	targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// List all the exception paths for this proxy
	results := targetProxy.AuthenticationProvider.BasicAuthExceptionRules
	if results == nil {
		// It is a config from a really old version of zoraxy. Overwrite it with empty array
		results = []*dynamicproxy.BasicAuthExceptionRule{}
	}
	js, _ := json.Marshal(results)
	utils.SendJSONResponse(w, string(js))
}

func AddProxyBasicAuthExceptionPaths(w http.ResponseWriter, r *http.Request) {
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	exceptionType, err := utils.PostInt(r, "type")
	if err != nil {
		exceptionType = 0x00 // Default to paths
	}

	// Load the target proxy object from router
	targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	switch exceptionType {
	case EXCEPTION_TYPE_PATH:
		matchingPrefix, err := utils.PostPara(r, "prefix")
		if err != nil {
			utils.SendErrorResponse(w, "Invalid matching prefix given")
			return
		}

		// Check if the prefix starts with /. If not, prepend it
		if !strings.HasPrefix(matchingPrefix, "/") {
			matchingPrefix = "/" + matchingPrefix
		}

		// Add a new exception rule if it is not already exists
		alreadyExists := false
		for _, thisExceptionRule := range targetProxy.AuthenticationProvider.BasicAuthExceptionRules {
			if thisExceptionRule.PathPrefix == matchingPrefix {
				alreadyExists = true
				break
			}
		}
		if alreadyExists {
			utils.SendErrorResponse(w, "This matching path already exists")
			return
		}
		// Match the prefix without regard to letter case. Defaults to false (case sensitive).
		caseInsensitive, _ := utils.PostBool(r, "caseinsensitive")
		// URI specification of the upstream: rfc3986 (latest, default) or rfc2396 (Tomcat, legacy).
		// Under rfc2396 paths such as /public/..;/admin do not match the prefix.
		uriSpec, _ := utils.PostPara(r, "urispec")
		uriSpec = strings.ToLower(strings.TrimSpace(uriSpec))
		if uriSpec != "" && uriSpec != "rfc3986" && uriSpec != "rfc2396" {
			utils.SendErrorResponse(w, "Invalid URI specification given")
			return
		}

		targetProxy.AuthenticationProvider.BasicAuthExceptionRules = append(targetProxy.AuthenticationProvider.BasicAuthExceptionRules, &dynamicproxy.BasicAuthExceptionRule{
			RuleType:            dynamicproxy.AuthExceptionType_Paths,
			PathPrefix:          strings.TrimSpace(matchingPrefix),
			CaseInsensitive:     caseInsensitive,
			RFC2396PathMatching: uriSpec == "rfc2396",
		})

	case EXCEPTION_TYPE_IP:
		matchingCIDR, err := utils.PostPara(r, "cidr")
		if err != nil {
			utils.SendErrorResponse(w, "Invalid matching CIDR given")
			return
		}

		// Accept CIDR, IP address, or wildcard like 192.168.0.*
		matchingCIDR = strings.TrimSpace(matchingCIDR)
		if !isValidClientIPPattern(matchingCIDR) {
			utils.SendErrorResponse(w, "Invalid CIDR, IP, or wildcard given")
			return
		}

		// Add a new exception rule if it is not already exists
		alreadyExists := false
		for _, thisExceptionRule := range targetProxy.AuthenticationProvider.BasicAuthExceptionRules {
			if thisExceptionRule.CIDR == matchingCIDR {
				alreadyExists = true
				break
			}
		}
		if alreadyExists {
			utils.SendErrorResponse(w, "This matching CIDR already exists")
			return
		}

		// Only trust proxy headers when explicitly requested. Defaults to false (secure).
		useTrustedProxy, _ := utils.PostBool(r, "trustproxy")

		targetProxy.AuthenticationProvider.BasicAuthExceptionRules = append(targetProxy.AuthenticationProvider.BasicAuthExceptionRules, &dynamicproxy.BasicAuthExceptionRule{
			RuleType:        dynamicproxy.AuthExceptionType_CIDR,
			CIDR:            strings.TrimSpace(matchingCIDR),
			UseTrustedProxy: useTrustedProxy,
		})

	default:
		// Invalid exception type given
		utils.SendErrorResponse(w, "Invalid exception type given")
		return

	}

	// Save configs to runtime and file
	targetProxy.UpdateToRuntime()
	if err := SaveReverseProxyConfig(targetProxy); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}

	utils.SendOK(w)
}

func RemoveProxyBasicAuthExceptionPaths(w http.ResponseWriter, r *http.Request) {
	// Delete a rule
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	exceptionType, err := utils.PostInt(r, "type")
	if err != nil {
		exceptionType = EXCEPTION_TYPE_PATH // Default to paths
	}

	matchingPrefix, err := utils.PostPara(r, "prefix")
	if err != nil {
		matchingPrefix = ""
	}

	matchingCIDR, err := utils.PostPara(r, "cidr")
	if err != nil {
		matchingCIDR = ""
	}

	var typeToCheck dynamicproxy.AuthExceptionType
	switch exceptionType {
	case EXCEPTION_TYPE_IP:
		typeToCheck = dynamicproxy.AuthExceptionType_CIDR
		// Check if the CIDR is valid
		if matchingCIDR == "" {
			utils.SendErrorResponse(w, "Invalid matching CIDR given")
			return
		}
	case EXCEPTION_TYPE_PATH:
		fallthrough // For backward compatibility
	default:
		typeToCheck = dynamicproxy.AuthExceptionType_Paths
		// Check if the prefix is valid
		if matchingPrefix == "" {
			utils.SendErrorResponse(w, "Invalid matching prefix given")
			return
		}
	}

	// Load the target proxy object from router
	targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	newExceptionRuleList := []*dynamicproxy.BasicAuthExceptionRule{}
	matchingExists := false
	for _, thisExceptionalRule := range targetProxy.AuthenticationProvider.BasicAuthExceptionRules {
		switch typeToCheck {
		case dynamicproxy.AuthExceptionType_CIDR:
			if thisExceptionalRule.CIDR != matchingCIDR {
				newExceptionRuleList = append(newExceptionRuleList, thisExceptionalRule)
			} else {
				matchingExists = true
			}
		case dynamicproxy.AuthExceptionType_Paths:
			fallthrough // For backward compatibility
		default:
			if thisExceptionalRule.PathPrefix != matchingPrefix {
				newExceptionRuleList = append(newExceptionRuleList, thisExceptionalRule)
			} else {
				matchingExists = true
			}

		}
	}

	if !matchingExists {
		utils.SendErrorResponse(w, "target matching rule not exists")
		return
	}

	targetProxy.AuthenticationProvider.BasicAuthExceptionRules = newExceptionRuleList

	// Save configs to runtime and file
	targetProxy.UpdateToRuntime()
	if err := SaveReverseProxyConfig(targetProxy); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}

	utils.SendOK(w)
}

// ListProxyZorxAuthExceptionRules lists all ZorxAuth exception rules for a given proxy endpoint.
func ListProxyZorxAuthExceptionRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	ep, err := utils.GetPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	results := targetProxy.AuthenticationProvider.ZorxAuthExceptionRules
	if results == nil {
		results = []*dynamicproxy.ZorxAuthExceptionRule{}
	}
	js, _ := json.Marshal(results)
	utils.SendJSONResponse(w, string(js))
}

// AddProxyZorxAuthExceptionRule adds a new ZorxAuth exception rule to a proxy endpoint.
func AddProxyZorxAuthExceptionRule(w http.ResponseWriter, r *http.Request) {
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	exceptionType, err := utils.PostInt(r, "type")
	if err != nil {
		exceptionType = EXCEPTION_TYPE_PATH
	}

	targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if targetProxy.AuthenticationProvider.ZorxAuthExceptionRules == nil {
		targetProxy.AuthenticationProvider.ZorxAuthExceptionRules = []*dynamicproxy.ZorxAuthExceptionRule{}
	}

	switch exceptionType {
	case EXCEPTION_TYPE_PATH:
		pattern, err := utils.PostPara(r, "pattern")
		if err != nil || strings.TrimSpace(pattern) == "" {
			utils.SendErrorResponse(w, "Invalid path pattern given")
			return
		}
		pattern = strings.TrimSpace(pattern)

		isRegex, _ := utils.PostBool(r, "isRegex")

		if isRegex {
			if _, err := regexp.Compile(pattern); err != nil {
				utils.SendErrorResponse(w, "Invalid regex pattern: "+err.Error())
				return
			}
		} else {
			if !strings.HasPrefix(pattern, "/") {
				pattern = "/" + pattern
			}
		}

		// Check for duplicates
		for _, rule := range targetProxy.AuthenticationProvider.ZorxAuthExceptionRules {
			if rule.RuleType == dynamicproxy.AuthExceptionType_Paths && rule.PathPattern == pattern && rule.IsRegex == isRegex {
				utils.SendErrorResponse(w, "This rule already exists")
				return
			}
		}

		targetProxy.AuthenticationProvider.ZorxAuthExceptionRules = append(targetProxy.AuthenticationProvider.ZorxAuthExceptionRules, &dynamicproxy.ZorxAuthExceptionRule{
			RuleType:    dynamicproxy.AuthExceptionType_Paths,
			PathPattern: pattern,
			IsRegex:     isRegex,
		})

	case EXCEPTION_TYPE_IP:
		cidr, err := utils.PostPara(r, "cidr")
		if err != nil || strings.TrimSpace(cidr) == "" {
			utils.SendErrorResponse(w, "Invalid CIDR given")
			return
		}
		cidr = strings.TrimSpace(cidr)

		// Validate the CIDR / IP / wildcard
		if !isValidClientIPPattern(cidr) {
			utils.SendErrorResponse(w, "Invalid CIDR, IP, or wildcard given")
			return
		}

		// Check for duplicates
		for _, rule := range targetProxy.AuthenticationProvider.ZorxAuthExceptionRules {
			if rule.RuleType == dynamicproxy.AuthExceptionType_CIDR && rule.CIDR == cidr {
				utils.SendErrorResponse(w, "This rule already exists")
				return
			}
		}

		useTrustedProxy, _ := utils.PostBool(r, "trustproxy")
		targetProxy.AuthenticationProvider.ZorxAuthExceptionRules = append(targetProxy.AuthenticationProvider.ZorxAuthExceptionRules, &dynamicproxy.ZorxAuthExceptionRule{
			RuleType:        dynamicproxy.AuthExceptionType_CIDR,
			CIDR:            cidr,
			UseTrustedProxy: useTrustedProxy,
		})

	default:
		utils.SendErrorResponse(w, "Invalid exception type given")
		return
	}

	targetProxy.UpdateToRuntime()
	if err := SaveReverseProxyConfig(targetProxy); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}
	utils.SendOK(w)
}

// RemoveProxyZorxAuthExceptionRule removes a ZorxAuth exception rule from a proxy endpoint.
func RemoveProxyZorxAuthExceptionRule(w http.ResponseWriter, r *http.Request) {
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "Invalid ep given")
		return
	}

	exceptionType, err := utils.PostInt(r, "type")
	if err != nil {
		exceptionType = EXCEPTION_TYPE_PATH
	}

	targetProxy, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	newRules := []*dynamicproxy.ZorxAuthExceptionRule{}
	matchingExists := false

	switch exceptionType {
	case EXCEPTION_TYPE_PATH:
		pattern, err := utils.PostPara(r, "pattern")
		if err != nil || strings.TrimSpace(pattern) == "" {
			utils.SendErrorResponse(w, "Invalid path pattern given")
			return
		}
		isRegex, _ := utils.PostBool(r, "isRegex")
		for _, rule := range targetProxy.AuthenticationProvider.ZorxAuthExceptionRules {
			if rule.RuleType == dynamicproxy.AuthExceptionType_Paths && rule.PathPattern == pattern && rule.IsRegex == isRegex {
				matchingExists = true
			} else {
				newRules = append(newRules, rule)
			}
		}
	case EXCEPTION_TYPE_IP:
		cidr, err := utils.PostPara(r, "cidr")
		if err != nil || strings.TrimSpace(cidr) == "" {
			utils.SendErrorResponse(w, "Invalid CIDR given")
			return
		}
		for _, rule := range targetProxy.AuthenticationProvider.ZorxAuthExceptionRules {
			if rule.RuleType == dynamicproxy.AuthExceptionType_CIDR && rule.CIDR == cidr {
				matchingExists = true
			} else {
				newRules = append(newRules, rule)
			}
		}
	default:
		utils.SendErrorResponse(w, "Invalid exception type given")
		return
	}

	if !matchingExists {
		utils.SendErrorResponse(w, "Target rule not found")
		return
	}

	targetProxy.AuthenticationProvider.ZorxAuthExceptionRules = newRules
	targetProxy.UpdateToRuntime()
	if err := SaveReverseProxyConfig(targetProxy); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
	}
	utils.SendOK(w)
}

// Report the current status of the reverse proxy server
func ReverseProxyStatus(w http.ResponseWriter, r *http.Request) {
	js, err := json.Marshal(dynamicProxyRouter)
	if err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Unable to marshal status data", err)
		utils.SendErrorResponse(w, "Unable to marshal status data")
		return
	}
	utils.SendJSONResponse(w, string(js))
}

// Toggle a certain rule on and off
func ReverseProxyToggleRuleSet(w http.ResponseWriter, r *http.Request) {
	// No need to check for type as root cannot be turned off
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "invalid ep given")
		return
	}

	targetProxyRule, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		utils.SendErrorResponse(w, "invalid endpoint given")
		return
	}

	isEnabled, err := utils.PostBool(r, "enable")
	if err != nil {
		isEnabled = true
	}

	// Flip the enable and disabled tag state
	targetProxyRule.Disabled = !isEnabled
	err = SaveReverseProxyConfig(targetProxyRule)
	if err != nil {
		utils.SendErrorResponse(w, "unable to save updated rule")
		return
	}

	// Update uptime monitor
	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

func ReverseProxyListDetail(w http.ResponseWriter, r *http.Request) {
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}

	switch eptype {
	case "host":
		epname, err := utils.PostPara(r, "epname")
		if err != nil {
			utils.SendErrorResponse(w, "epname not defined")
			return
		}
		epname = strings.ToLower(strings.TrimSpace(epname))
		endpointRaw, ok := dynamicProxyRouter.ProxyEndpoints.Load(epname)
		if !ok {
			utils.SendErrorResponse(w, "proxy rule not found")
			return
		}
		targetEndpoint := dynamicproxy.CopyEndpoint(endpointRaw.(*dynamicproxy.ProxyEndpoint))
		js, _ := json.Marshal(targetEndpoint)
		utils.SendJSONResponse(w, string(js))
	case "root":
		js, _ := json.Marshal(dynamicProxyRouter.Root)
		utils.SendJSONResponse(w, string(js))
	default:
		utils.SendErrorResponse(w, "Invalid type given")
	}
}

// List all tags used in the proxy rules
func ReverseProxyListTags(w http.ResponseWriter, r *http.Request) {
	results := []string{}
	dynamicProxyRouter.ProxyEndpoints.Range(func(key, value any) bool {
		thisEndpoint := value.(*dynamicproxy.ProxyEndpoint)
		for _, tag := range thisEndpoint.Tags {
			if !utils.StringInArray(results, tag) {
				results = append(results, tag)
			}
		}
		return true
	})

	js, _ := json.Marshal(results)
	utils.SendJSONResponse(w, string(js))
}

func ReverseProxyList(w http.ResponseWriter, r *http.Request) {
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}

	switch eptype {
	case "host":
		results := []*dynamicproxy.ProxyEndpoint{}
		dynamicProxyRouter.ProxyEndpoints.Range(func(key, value any) bool {
			thisEndpoint := dynamicproxy.CopyEndpoint(value.(*dynamicproxy.ProxyEndpoint))
			// Clear the auth passwords before showing to front-end
			cleanedCredentials := []*dynamicproxy.BasicAuthCredentials{}
			for _, user := range thisEndpoint.AuthenticationProvider.BasicAuthCredentials {
				cleanedCredentials = append(cleanedCredentials, &dynamicproxy.BasicAuthCredentials{
					Username:     user.Username,
					PasswordHash: "",
				})
			}
			thisEndpoint.AuthenticationProvider.BasicAuthCredentials = cleanedCredentials
			results = append(results, thisEndpoint)
			return true
		})

		sort.Slice(results, func(i, j int) bool {
			return results[i].RootOrMatchingDomain < results[j].RootOrMatchingDomain
		})

		js, _ := json.Marshal(results)
		utils.SendJSONResponse(w, string(js))
	case "root":
		js, _ := json.Marshal(dynamicProxyRouter.Root)
		utils.SendJSONResponse(w, string(js))
	default:
		utils.SendErrorResponse(w, "Invalid type given")
	}
}

// Handle port 80 incoming traffics
func HandleUpdatePort80Listener(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// Load the current status from database and runtime
		currentEnabled := false
		err := sysdb.Read("settings", "listenP80", &currentEnabled)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Get the runtime status
		runtimeEnabled := dynamicProxyRouter.GetPort80ListenerState()

		// Return both config and runtime status
		result := map[string]bool{
			"config":  currentEnabled,
			"runtime": runtimeEnabled,
		}
		js, _ := json.Marshal(result)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		enabled, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "enable state not set or invalid")
			return
		}
		if enabled {
			// Check if port 80 is already used by other services
			if netutils.CheckIfPortOccupied(80) && !dynamicProxyRouter.GetPort80ListenerState() {
				utils.SendErrorResponse(w, "Port 80 is already used by other services")
				return
			}
			if err := sysdb.Write("settings", "listenP80", true); err != nil {
				SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
			}
			SystemWideLogger.Println("Enabling port 80 listener")
			dynamicProxyRouter.UpdatePort80ListenerState(true)
		} else {
			if err := sysdb.Write("settings", "listenP80", false); err != nil {
				SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
			}
			SystemWideLogger.Println("Disabling port 80 listener")
			dynamicProxyRouter.UpdatePort80ListenerState(false)
		}
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// Handle https redirect
func HandleUpdateHttpsRedirect(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		currentRedirectToHttps := false
		// Load the current status
		err := sysdb.Read("settings", "redirect", &currentRedirectToHttps)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		js, _ := json.Marshal(currentRedirectToHttps)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		useRedirect, err := utils.PostBool(r, "set")
		if err != nil {
			utils.SendErrorResponse(w, "status not set")
			return
		}

		if dynamicProxyRouter.Option.Port == 80 {
			utils.SendErrorResponse(w, "This option is not available when listening on port 80")
			return
		}
		if useRedirect {
			if err := sysdb.Write("settings", "redirect", true); err != nil {
				SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
			}
			SystemWideLogger.Println("Updating force HTTPS redirection to true")
			dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(true)
		} else {
			if err := sysdb.Write("settings", "redirect", false); err != nil {
				SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
			}
			SystemWideLogger.Println("Updating force HTTPS redirection to false")
			dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(false)
		}

		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// Handle checking if the current user is accessing via the reverse proxied interface
// Of the management interface.
func HandleManagementProxyCheck(w http.ResponseWriter, r *http.Request) {
	isProxied := dynamicProxyRouter.IsProxiedSubdomain(r)
	js, _ := json.Marshal(isProxied)
	utils.SendJSONResponse(w, string(js))
}

func HandleDevelopmentModeChange(w http.ResponseWriter, r *http.Request) {
	enableDevelopmentMode, err := utils.GetBool(r, "enable")
	if err != nil {
		// Load the current development mode toggle state
		js, _ := json.Marshal(dynamicProxyRouter.Option.NoCache)
		utils.SendJSONResponse(w, string(js))
	} else {
		// Write changes to runtime
		dynamicProxyRouter.Option.NoCache = enableDevelopmentMode

		// Write changes to database
		if err := sysdb.Write("settings", "devMode", enableDevelopmentMode); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
		}

		utils.SendOK(w)
	}
}

// HandleProxyProtocolChange handles the PROXY protocol v1/v2 toggle
// This requires a listener restart to take effect
func HandleProxyProtocolChange(w http.ResponseWriter, r *http.Request) {
	enableProxyProtocol, err := utils.GetBool(r, "enable")
	if err != nil {
		// Load the current proxy protocol toggle state
		js, _ := json.Marshal(dynamicProxyRouter.Option.UseProxyProtocol)
		utils.SendJSONResponse(w, string(js))
	} else {
		// Update the option value
		dynamicProxyRouter.Option.UseProxyProtocol = enableProxyProtocol

		// Write changes to database
		if err := sysdb.Write("settings", "useProxyProtocol", enableProxyProtocol); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
		}

		// PROXY protocol and HTTP/3 (QUIC) are mutually exclusive, turn off QUIC
		if enableProxyProtocol && dynamicProxyRouter.Option.EnableH3 {
			dynamicProxyRouter.Option.EnableH3 = false
			if err := sysdb.Write("settings", "enableQuic", false); err != nil {
				SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
			}
			SystemWideLogger.Println("PROXY protocol enabled, disabling HTTP/3 (QUIC) as they are incompatible")
		}

		// Restart the proxy to apply the changes if running
		if dynamicProxyRouter.Running {
			SystemWideLogger.Println("PROXY protocol setting changed, restarting proxy server...")
			err := dynamicProxyRouter.Restart()
			if err != nil {
				utils.SendErrorResponse(w, "Failed to restart proxy: "+err.Error())
				return
			}
		}
		utils.SendOK(w)
	}
}

// HandleQuicToggle handles the HTTP/3 (QUIC) listener enable/disable toggle.
// This requires a listener restart to take effect.
// GET returns the current state; state changes are only accepted via POST form data.
func HandleQuicToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// Load the current QUIC toggle state
		js, _ := json.Marshal(dynamicProxyRouter.Option.EnableH3)
		utils.SendJSONResponse(w, string(js))
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	enableQuic, err := utils.PostBool(r, "enable")
	if err != nil {
		utils.SendErrorResponse(w, "Missing or invalid enable parameter")
		return
	}

	// Update the option value
	dynamicProxyRouter.Option.EnableH3 = enableQuic

	// Write changes to database
	if err := sysdb.Write("settings", "enableQuic", enableQuic); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
	}

	// PROXY protocol and HTTP/3 (QUIC) are mutually exclusive, turn off PROXY protocol
	if enableQuic && dynamicProxyRouter.Option.UseProxyProtocol {
		dynamicProxyRouter.Option.UseProxyProtocol = false
		if err := sysdb.Write("settings", "useProxyProtocol", false); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
		}
		SystemWideLogger.Println("HTTP/3 (QUIC) enabled, disabling PROXY protocol as they are incompatible")
	}

	// Restart the proxy to apply the changes if running
	if dynamicProxyRouter.Running {
		SystemWideLogger.Println("HTTP/3 (QUIC) setting changed, restarting proxy server...")
		err := dynamicProxyRouter.Restart()
		if err != nil {
			utils.SendErrorResponse(w, "Failed to restart proxy: "+err.Error())
			return
		}
	}
	utils.SendOK(w)
}

func HandleGlobalProxyTimeoutSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		js, _ := json.Marshal(globalProxyTimeoutSettings{
			ReadHeaderTimeout: int(dynamicProxyRouter.Option.ReadHeaderTimeout),
			WriteTimeout:      int(dynamicProxyRouter.Option.WriteTimeout),
			IdleTimeout:       int(dynamicProxyRouter.Option.IdleTimeout),
		})
		utils.SendJSONResponse(w, string(js))
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	readHeaderTimeout, err := utils.PostInt(r, "readHeaderTimeout")
	if err != nil || readHeaderTimeout < 0 {
		utils.SendErrorResponse(w, "Invalid read header timeout given")
		return
	}

	writeTimeout, err := utils.PostInt(r, "writeTimeout")
	if err != nil || writeTimeout < 0 {
		utils.SendErrorResponse(w, "Invalid write timeout given")
		return
	}

	idleTimeout, err := utils.PostInt(r, "idleTimeout")
	if err != nil || idleTimeout < 0 {
		utils.SendErrorResponse(w, "Invalid idle timeout given")
		return
	}

	previousSettings := globalProxyTimeoutSettings{
		ReadHeaderTimeout: int(dynamicProxyRouter.Option.ReadHeaderTimeout),
		WriteTimeout:      int(dynamicProxyRouter.Option.WriteTimeout),
		IdleTimeout:       int(dynamicProxyRouter.Option.IdleTimeout),
	}

	dynamicProxyRouter.Option.ReadHeaderTimeout = int64(readHeaderTimeout)
	dynamicProxyRouter.Option.WriteTimeout = int64(writeTimeout)
	dynamicProxyRouter.Option.IdleTimeout = int64(idleTimeout)

	if dynamicProxyRouter.Running {
		if err := dynamicProxyRouter.Restart(); err != nil {
			dynamicProxyRouter.Option.ReadHeaderTimeout = int64(previousSettings.ReadHeaderTimeout)
			dynamicProxyRouter.Option.WriteTimeout = int64(previousSettings.WriteTimeout)
			dynamicProxyRouter.Option.IdleTimeout = int64(previousSettings.IdleTimeout)
			utils.SendErrorResponse(w, "Failed to restart proxy: "+err.Error())
			return
		}
	}

	if err := sysdb.Write("settings", "readHeaderTimeout", readHeaderTimeout); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
	}
	if err := sysdb.Write("settings", "writeTimeout", writeTimeout); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
	}
	if err := sysdb.Write("settings", "idleTimeout", idleTimeout); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
	}

	utils.SendOK(w)
}

// Handle incoming port set. Change the current proxy incoming port
func HandleIncomingPortSet(w http.ResponseWriter, r *http.Request) {
	newIncomingPort, err := utils.PostPara(r, "incoming")
	if err != nil {
		utils.SendErrorResponse(w, "invalid incoming port given")
		return
	}

	newIncomingPortInt, err := strconv.Atoi(newIncomingPort)
	if err != nil {
		utils.SendErrorResponse(w, "Invalid incoming port given")
		return
	}

	rootProxyTargetOrigin := ""
	if len(dynamicProxyRouter.Root.ActiveOrigins) > 0 {
		rootProxyTargetOrigin = dynamicProxyRouter.Root.ActiveOrigins[0].OriginIpOrDomain
	}

	// Check if it is identical as proxy root (recursion!)
	if dynamicProxyRouter.Root == nil || rootProxyTargetOrigin == "" {
		// Check if proxy root is set before checking recursive listen
		// Fixing issue #43
		utils.SendErrorResponse(w, "Set Proxy Root before changing inbound port")
		return
	}

	proxyRoot := strings.TrimSuffix(rootProxyTargetOrigin, "/")
	if strings.EqualFold(proxyRoot, "localhost:"+strconv.Itoa(newIncomingPortInt)) || strings.EqualFold(proxyRoot, "127.0.0.1:"+strconv.Itoa(newIncomingPortInt)) {
		// Listening port is same as proxy root
		// Not allow recursive settings
		utils.SendErrorResponse(w, "Recursive listening port! Check your proxy root settings.")
		return
	}

	// Stop and change the setting of the reverse proxy service
	if dynamicProxyRouter.Running {
		dynamicProxyRouter.Option.Port = newIncomingPortInt
		time.Sleep(300 * time.Millisecond) // Fixed start fail issue
		if err := dynamicProxyRouter.Restart(); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to restart proxy service", err)
		}
	} else {
		// Only change setting but not starting the proxy service
		dynamicProxyRouter.Option.Port = newIncomingPortInt
	}

	if err := sysdb.Write("settings", "inbound", newIncomingPortInt); err != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Failed to write reverse proxy setting", err)
	}

	utils.SendOK(w)
}

/* Handle Custom Header Rules */
//List all the custom header defined in this proxy rule

func HandleCustomHeaderList(w http.ResponseWriter, r *http.Request) {
	epType, err := utils.GetPara(r, "type")
	if err != nil {
		utils.SendErrorResponse(w, "endpoint type not defined")
		return
	}

	domain, err := utils.GetPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "domain or matching rule not defined")
		return
	}

	var targetProxyEndpoint *dynamicproxy.ProxyEndpoint
	if epType == "root" {
		targetProxyEndpoint = dynamicProxyRouter.Root
	} else {
		ep, err := dynamicProxyRouter.LoadProxy(domain)
		if err != nil {
			utils.SendErrorResponse(w, "target endpoint not exists")
			return
		}

		targetProxyEndpoint = ep
	}

	// List all custom headers
	customHeaderList := targetProxyEndpoint.HeaderRewriteRules.UserDefinedHeaders
	if customHeaderList == nil {
		customHeaderList = []*rewrite.UserDefinedHeader{}
	}
	js, _ := json.Marshal(customHeaderList)
	utils.SendJSONResponse(w, string(js))
}

// Add a new header to the target endpoint
func HandleCustomHeaderAdd(w http.ResponseWriter, r *http.Request) {
	rewriteType, err := utils.PostPara(r, "type")
	if err != nil {
		utils.SendErrorResponse(w, "rewriteType not defined")
		return
	}

	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "domain or matching rule not defined")
		return
	}

	direction, err := utils.PostPara(r, "direction")
	if err != nil {
		utils.SendErrorResponse(w, "HTTP modifiy direction not set")
		return
	}

	name, err := utils.PostPara(r, "name")
	if err != nil {
		utils.SendErrorResponse(w, "HTTP header name not set")
		return
	}

	value, err := utils.PostPara(r, "value")
	if err != nil && rewriteType == "add" {
		utils.SendErrorResponse(w, "HTTP header value not set")
		return
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	// Create a Custom Header Definition type
	var rewriteDirection rewrite.HeaderDirection
	switch direction {
	case "toOrigin":
		rewriteDirection = rewrite.HeaderDirection_ZoraxyToUpstream
	case "toClient":
		rewriteDirection = rewrite.HeaderDirection_ZoraxyToDownstream
	default:
		// Unknown direction
		utils.SendErrorResponse(w, "header rewrite direction not supported")
		return
	}

	isRemove := rewriteType == "remove"

	headerRewriteDefinition := rewrite.UserDefinedHeader{
		Key:       name,
		Value:     value,
		Direction: rewriteDirection,
		IsRemove:  isRemove,
	}

	// Create a new custom header object
	err = targetProxyEndpoint.AddUserDefinedHeader(&headerRewriteDefinition)
	if err != nil {
		utils.SendErrorResponse(w, "unable to add header rewrite rule: "+err.Error())
		return
	}

	// Save it (no need reload as header are not handled by dpcore)
	err = SaveReverseProxyConfig(targetProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, "unable to save update")
		return
	}

	utils.SendOK(w)
}

// Remove a header from the target endpoint
func HandleCustomHeaderRemove(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "domain or matching rule not defined")
		return
	}

	name, err := utils.PostPara(r, "name")
	if err != nil {
		utils.SendErrorResponse(w, "HTTP header name not set")
		return
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	err = targetProxyEndpoint.RemoveUserDefinedHeader(name)
	if err != nil {
		utils.SendErrorResponse(w, "unable to remove header rewrite rule: "+err.Error())
		return
	}

	err = SaveReverseProxyConfig(targetProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, "unable to save update")
		return
	}

	utils.SendOK(w)
}

func HandleHostOverwrite(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		domain, err = utils.GetPara(r, "domain")
		if err != nil {
			utils.SendErrorResponse(w, "domain or matching rule not defined")
			return
		}
	}
	// Get the proxy endpoint object dedicated to this domain
	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Get the current host header
		js, _ := json.Marshal(targetProxyEndpoint.HeaderRewriteRules.RequestHostOverwrite)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		// Set the new host header
		newHostname, _ := utils.PostPara(r, "hostname")

		// As this will require change in the proxy instance we are running
		// we need to clone and respawn this proxy endpoint
		newProxyEndpoint := targetProxyEndpoint.Clone()
		newProxyEndpoint.HeaderRewriteRules.RequestHostOverwrite = newHostname
		// Save proxy endpoint
		err = SaveReverseProxyConfig(newProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Spawn a new endpoint with updated dpcore
		preparedEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(newProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Remove the old endpoint
		err = targetProxyEndpoint.Remove()
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Add the newly prepared endpoint to runtime
		err = dynamicProxyRouter.AddProxyRouteToRuntime(preparedEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Print log message
		if newHostname != "" {
			SystemWideLogger.Println("Updated " + domain + " hostname overwrite to: " + newHostname)
		} else {
			SystemWideLogger.Println("Removed " + domain + " hostname overwrite")
		}

		utils.SendOK(w)
	default:
		// Invalid method
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleHopByHop get and set the hop by hop remover state
// note that it shows the DISABLE STATE of hop-by-hop remover, not the enable state
func HandleHopByHop(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		domain, err = utils.GetPara(r, "domain")
		if err != nil {
			utils.SendErrorResponse(w, "domain or matching rule not defined")
			return
		}
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Get the current hop by hop header state
		js, _ := json.Marshal(!targetProxyEndpoint.HeaderRewriteRules.DisableHopByHopHeaderRemoval)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		// Set the hop by hop header state
		enableHopByHopRemover, _ := utils.PostBool(r, "removeHopByHop")

		// As this will require change in the proxy instance we are running
		// we need to clone and respawn this proxy endpoint
		newProxyEndpoint := targetProxyEndpoint.Clone()
		// Storage file use false as default, so disable removal = not enable remover
		newProxyEndpoint.HeaderRewriteRules.DisableHopByHopHeaderRemoval = !enableHopByHopRemover

		// Save proxy endpoint
		err = SaveReverseProxyConfig(newProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Spawn a new endpoint with updated dpcore
		preparedEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(newProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Remove the old endpoint
		err = targetProxyEndpoint.Remove()
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Add the newly prepared endpoint to runtime
		err = dynamicProxyRouter.AddProxyRouteToRuntime(preparedEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Print log message
		if enableHopByHopRemover {
			SystemWideLogger.Println("Enabled hop-by-hop headers removal on " + domain)
		} else {
			SystemWideLogger.Println("Disabled hop-by-hop headers removal on " + domain)
		}

		utils.SendOK(w)

	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleUserAgent get and set the user agent header remover state
// note that it shows the ENABLE STATE of user-agent remover, not the disable state
func HandleUserAgent(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		domain, err = utils.GetPara(r, "domain")
		if err != nil {
			utils.SendErrorResponse(w, "domain or matching rule not defined")
			return
		}
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Get the current user agent header state
		js, _ := json.Marshal(!targetProxyEndpoint.HeaderRewriteRules.DisableUserAgentHeaderRemoval)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		// Set the user agent header state
		enableUserAgentRemover, _ := utils.PostBool(r, "removeUserAgent")

		// As this will require change in the proxy instance we are running
		// we need to clone and respawn this proxy endpoint
		newProxyEndpoint := targetProxyEndpoint.Clone()
		// Storage file use false as default, so disable removal = not enable remover
		newProxyEndpoint.HeaderRewriteRules.DisableUserAgentHeaderRemoval = !enableUserAgentRemover

		// Save proxy endpoint
		err = SaveReverseProxyConfig(newProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Spawn a new endpoint with updated dpcore
		preparedEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(newProxyEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Remove the old endpoint
		err = targetProxyEndpoint.Remove()
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Add the newly prepared endpoint to runtime
		err = dynamicProxyRouter.AddProxyRouteToRuntime(preparedEndpoint)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Print log message
		if enableUserAgentRemover {
			SystemWideLogger.Println("Enabled user-agent header removal on " + domain)
		} else {
			SystemWideLogger.Println("Disabled user-agent header removal on " + domain)
		}

		utils.SendOK(w)

	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// Handle view or edit HSTS states
func HandleHSTSState(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		domain, err = utils.GetPara(r, "domain")
		if err != nil {
			utils.SendErrorResponse(w, "domain or matching rule not defined")
			return
		}
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Return current HSTS enable state
		hstsAge := targetProxyEndpoint.HeaderRewriteRules.HSTSMaxAge
		js, _ := json.Marshal(hstsAge)
		utils.SendJSONResponse(w, string(js))
		return
	case http.MethodPost:
		newMaxAge, err := utils.PostInt(r, "maxage")
		if err != nil {
			utils.SendErrorResponse(w, "maxage not defeined")
			return
		}

		if newMaxAge == 0 || newMaxAge >= 31536000 {
			targetProxyEndpoint.HeaderRewriteRules.HSTSMaxAge = int64(newMaxAge)
			err = SaveReverseProxyConfig(targetProxyEndpoint)
			if err != nil {
				utils.SendErrorResponse(w, "save HSTS state failed: "+err.Error())
				return
			}
			targetProxyEndpoint.UpdateToRuntime()
		} else {
			utils.SendErrorResponse(w, "invalid max age given")
			return
		}
		utils.SendOK(w)
		return
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandlePermissionPolicy handle read or write to permission policy
func HandlePermissionPolicy(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		domain, err = utils.GetPara(r, "domain")
		if err != nil {
			utils.SendErrorResponse(w, "domain or matching rule not defined")
			return
		}
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	switch r.Method {
	case http.MethodGet:
		type CurrentPolicyState struct {
			PPEnabled     bool
			CurrentPolicy *permissionpolicy.PermissionsPolicy
		}

		currentPolicy := permissionpolicy.GetDefaultPermissionPolicy()
		if targetProxyEndpoint.HeaderRewriteRules.PermissionPolicy != nil {
			currentPolicy = targetProxyEndpoint.HeaderRewriteRules.PermissionPolicy
		}
		result := CurrentPolicyState{
			PPEnabled:     targetProxyEndpoint.HeaderRewriteRules.EnablePermissionPolicyHeader,
			CurrentPolicy: currentPolicy,
		}

		js, _ := json.Marshal(result)
		utils.SendJSONResponse(w, string(js))
		return
	case http.MethodPost:
		// Update the enable state of permission policy
		enableState, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "invalid enable state given")
			return
		}

		targetProxyEndpoint.HeaderRewriteRules.EnablePermissionPolicyHeader = enableState
		if err := SaveReverseProxyConfig(targetProxyEndpoint); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
		}
		targetProxyEndpoint.UpdateToRuntime()
		utils.SendOK(w)
		return
	case http.MethodPut:
		// Store the new permission policy
		newPermissionPolicyJSONString, err := utils.PostPara(r, "pp")
		if err != nil {
			utils.SendErrorResponse(w, "missing pp (permission policy) paramter")
			return
		}

		// Parse the permission policy from JSON string
		newPermissionPolicy := permissionpolicy.GetDefaultPermissionPolicy()
		err = json.Unmarshal([]byte(newPermissionPolicyJSONString), &newPermissionPolicy)
		if err != nil {
			utils.SendErrorResponse(w, "permission policy parse error: "+err.Error())
			return
		}

		// Save it to file
		targetProxyEndpoint.HeaderRewriteRules.PermissionPolicy = newPermissionPolicy
		if err := SaveReverseProxyConfig(targetProxyEndpoint); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
		}
		targetProxyEndpoint.UpdateToRuntime()
		utils.SendOK(w)
		return
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

func HandleWsHeaderBehavior(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		domain, err = utils.GetPara(r, "domain")
		if err != nil {
			utils.SendErrorResponse(w, "domain or matching rule not defined")
			return
		}
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	switch r.Method {
	case http.MethodGet:
		js, _ := json.Marshal(targetProxyEndpoint.EnableWebsocketCustomHeaders)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		enableWsHeader, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "invalid enable state given")
			return
		}

		targetProxyEndpoint.EnableWebsocketCustomHeaders = enableWsHeader
		if err := SaveReverseProxyConfig(targetProxyEndpoint); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Failed to save proxy configuration", err)
		}
		targetProxyEndpoint.UpdateToRuntime()
		utils.SendOK(w)

	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleGetListeningPorts gets the listening ports for a specific proxy endpoint
func HandleGetListeningPorts(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.GetPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "domain not specified")
		return
	}

	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	listeningPorts := targetProxyEndpoint.ListeningPorts
	if listeningPorts == nil {
		listeningPorts = []string{}
	}

	js, _ := json.Marshal(listeningPorts)
	utils.SendJSONResponse(w, string(js))
}

// HandleSetListeningPorts sets the listening ports for a specific proxy endpoint
func HandleSetListeningPorts(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "domain not specified")
		return
	}

	portsJSON, err := utils.PostPara(r, "ports")
	if err != nil {
		utils.SendErrorResponse(w, "ports not specified")
		return
	}

	newPorts, err := parseListeningPorts(portsJSON)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Load the target proxy endpoint
	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		utils.SendErrorResponse(w, "target endpoint not exists")
		return
	}

	// Update the listening ports
	targetProxyEndpoint.ListeningPorts = newPorts

	// Save to file
	err = SaveReverseProxyConfig(targetProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, "failed to save config: "+err.Error())
		return
	}

	// Update the runtime configuration without restart
	targetProxyEndpoint.UpdateToRuntime()

	// Update secondary listeners dynamically
	dynamicProxyRouter.UpdateSecondaryListeners()

	SystemWideLogger.Println("Updated listening ports for " + domain)
	utils.SendOK(w)
}

// HandleListSecondaryListeners lists all secondary listening ports and their associated domains
func HandleListSecondaryListeners(w http.ResponseWriter, r *http.Request) {
	type ListenerInfo struct {
		Address string   `json:"address"`
		Domains []string `json:"domains"`
	}

	commonPorts := dynamicProxyRouter.GetCommonListeningPorts()

	// Convert map to sorted array for better display
	var listeners []ListenerInfo
	for addr, domains := range commonPorts {
		listeners = append(listeners, ListenerInfo{
			Address: addr,
			Domains: domains,
		})
	}

	// Sort by address for consistent display
	sort.Slice(listeners, func(i, j int) bool {
		return listeners[i].Address < listeners[j].Address
	})

	js, _ := json.Marshal(listeners)
	utils.SendJSONResponse(w, string(js))
}
