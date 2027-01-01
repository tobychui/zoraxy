package main

import (
	"net/http"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/netstat"
)

/*
	plugin_api.go

	Module to register all the REST API endpoints for various management functions

	**Important Notes**
	These APIs are for plugin use only. If you are implementing a new feature for the
	webmin UI, add them in api.go instead of this file.
*/

// Register the APIs for HTTP proxy management functions
func RegisterHTTPProxyRestAPI(authMiddleware *auth.PluginAuthMiddleware) {
	/* Reverse Proxy Settings & Status */
	registerPluginAPIRoute(authMiddleware, "/api/proxy/add", ReverseProxyHandleAddEndpoint)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/status", ReverseProxyStatus)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/list", ReverseProxyList)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/listTags", ReverseProxyListTags)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/detail", ReverseProxyListDetail)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/setAlias", ReverseProxyHandleAlias)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/setHostname", ReverseProxyHandleSetHostname)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/del", DeleteProxyEndpoint)
	/* Reverse proxy upstream (load balance) */
	registerPluginAPIRoute(authMiddleware, "/api/proxy/upstream/list", ReverseProxyUpstreamList)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/upstream/add", ReverseProxyUpstreamAdd)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/upstream/setPriority", ReverseProxyUpstreamSetPriority)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/upstream/update", ReverseProxyUpstreamUpdate)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/upstream/remove", ReverseProxyUpstreamDelete)
	/* Reverse proxy virtual directory */
	registerPluginAPIRoute(authMiddleware, "/api/proxy/vdir/list", ReverseProxyListVdir)
	/* Reverse proxy user-defined header */
	registerPluginAPIRoute(authMiddleware, "/api/proxy/header/list", HandleCustomHeaderList)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/header/add", HandleCustomHeaderAdd)
	registerPluginAPIRoute(authMiddleware, "/api/proxy/header/remove", HandleCustomHeaderRemove)
	/* Reverse proxy auth related */
	registerPluginAPIRoute(authMiddleware, "/api/proxy/auth/exceptions/list", ListProxyBasicAuthExceptionPaths)
	/* ZorxAuth SSO per-endpoint exception rules */
	registerPluginAPIRoute(authMiddleware, "/api/proxy/auth/zorxauth/exceptions/list", ListProxyZorxAuthExceptionRules)
}

// Register the APIs for redirection rules management functions
func RegisterRedirectionRestAPI(authRouter *auth.PluginAuthMiddleware) {
	registerPluginAPIRoute(authRouter, "/api/redirect/list", handleListRedirectionRules)
}

// Register the APIs for access rules management functions
func RegisterAccessRuleRestAPI(authRouter *auth.PluginAuthMiddleware) {
	/* Access Rules Settings & Status */
	registerPluginAPIRoute(authRouter, "/api/access/list", handleListAccessRules)
	// authRouter.HandleFunc("/api/access/attach", handleAttachRuleToHost)
	// authRouter.HandleFunc("/api/access/create", handleCreateAccessRule)
	// authRouter.HandleFunc("/api/access/remove", handleRemoveAccessRule)
	// authRouter.HandleFunc("/api/access/update", handleUpadateAccessRule)
	/* Blacklist */
	registerPluginAPIRoute(authRouter, "/api/blacklist/list", handleListBlacklisted)
	registerPluginAPIRoute(authRouter, "/api/blacklist/country/add", handleCountryBlacklistAdd)
	registerPluginAPIRoute(authRouter, "/api/blacklist/country/remove", handleCountryBlacklistRemove)
	registerPluginAPIRoute(authRouter, "/api/blacklist/ip/add", handleIpBlacklistAdd)
	registerPluginAPIRoute(authRouter, "/api/blacklist/ip/remove", handleIpBlacklistRemove)
	registerPluginAPIRoute(authRouter, "/api/blacklist/enable", handleBlacklistEnable)
	/* Whitelist */
	registerPluginAPIRoute(authRouter, "/api/whitelist/list", handleListWhitelisted)
	registerPluginAPIRoute(authRouter, "/api/whitelist/country/add", handleCountryWhitelistAdd)
	registerPluginAPIRoute(authRouter, "/api/whitelist/country/remove", handleCountryWhitelistRemove)
	registerPluginAPIRoute(authRouter, "/api/whitelist/ip/add", handleIpWhitelistAdd)
	registerPluginAPIRoute(authRouter, "/api/whitelist/ip/remove", handleIpWhitelistRemove)
	registerPluginAPIRoute(authRouter, "/api/whitelist/enable", handleWhitelistEnable)
	registerPluginAPIRoute(authRouter, "/api/whitelist/allowLocal", handleWhitelistAllowLoopback)
	/* Quick Ban List */
	registerPluginAPIRoute(authRouter, "/api/quickban/list", handleListQuickBan)
}

// Register the APIs for path blocking rules management functions, WIP
func RegisterPathRuleRestAPI(authRouter *auth.PluginAuthMiddleware) {
	registerPluginAPIRoute(authRouter, "/api/pathrule/list", pathRuleHandler.HandleListBlockingPath)
}

// Register the APIs statistic anlysis and uptime monitoring functions
func RegisterStatisticalRestAPI(authRouter *auth.PluginAuthMiddleware) {
	/* Traffic Summary */
	registerPluginAPIRoute(authRouter, "/api/stats/summary", statisticCollector.HandleTodayStatLoad)
	registerPluginAPIRoute(authRouter, "/api/stats/countries", HandleCountryDistrSummary)
	registerPluginAPIRoute(authRouter, "/api/stats/netstat", netstatBuffers.HandleGetNetworkInterfaceStats)
	registerPluginAPIRoute(authRouter, "/api/stats/netstatgraph", netstatBuffers.HandleGetBufferedNetworkInterfaceStats)
	registerPluginAPIRoute(authRouter, "/api/stats/listnic", netstat.HandleListNetworkInterfaces)
	/* Zoraxy Analytic */
	registerPluginAPIRoute(authRouter, "/api/analytic/list", AnalyticLoader.HandleSummaryList)
	registerPluginAPIRoute(authRouter, "/api/analytic/load", AnalyticLoader.HandleLoadTargetDaySummary)
	registerPluginAPIRoute(authRouter, "/api/analytic/loadRange", AnalyticLoader.HandleLoadTargetRangeSummary)
	registerPluginAPIRoute(authRouter, "/api/analytic/exportRange", AnalyticLoader.HandleRangeExport)
	registerPluginAPIRoute(authRouter, "/api/analytic/resetRange", AnalyticLoader.HandleRangeReset)
	registerPluginAPIRoute(authRouter, "/api/analytic/resetAll", AnalyticLoader.HandleResetAllStats)
	/* UpTime Monitor */
	registerPluginAPIRoute(authRouter, "/api/utm/list", HandleUptimeMonitorListing)
}

// Register the APIs for Stream (TCP / UDP) Proxy management functions
func RegisterStreamProxyRestAPI(authRouter *auth.PluginAuthMiddleware) {
	registerPluginAPIRoute(authRouter, "/api/streamprox/config/list", streamProxyManager.HandleListConfigs)
	registerPluginAPIRoute(authRouter, "/api/streamprox/config/status", streamProxyManager.HandleGetProxyStatus)
}

// Register the APIs for mDNS service management functions
func RegisterMDNSRestAPI(authRouter *auth.PluginAuthMiddleware) {
	registerPluginAPIRoute(authRouter, "/api/mdns/list", HandleMdnsListing)
}

// Register the APIs for Static Web Server management functions
func RegisterStaticWebServerRestAPI(authRouter *auth.PluginAuthMiddleware) {
	/* Static Web Server Controls */
	registerPluginAPIRoute(authRouter, "/api/webserv/status", staticWebServer.HandleGetStatus)

	// File manager list api removed due to WebDAV implementation
}

func RegisterPluginRestAPI(authRouter *auth.PluginAuthMiddleware) {
	registerPluginAPIRoute(authRouter, "/api/plugins/list", pluginManager.HandleListPlugins)
	registerPluginAPIRoute(authRouter, "/api/plugins/info", pluginManager.HandlePluginInfo)

	registerPluginAPIRoute(authRouter, "/api/plugins/groups/list", pluginManager.HandleListPluginGroups)

	registerPluginAPIRoute(authRouter, "/api/plugins/store/list", pluginManager.HandleListDownloadablePlugins)

	// recall that these plugin APIs are under the /plugin path, so
	// the full path to this endpoint is /plugin/event/emit
	registerPluginAPIRoute(authRouter, "/event/emit", pluginManager.HandleEmitCustomEvent)
}

/* Register all the APIs */
func initRestAPI(targetMux *http.ServeMux) {
	authMiddleware := auth.NewPluginAuthMiddleware(
		auth.PluginMiddlewareOptions{
			TargetMux:     targetMux,
			ApiKeyManager: pluginApiKeyManager,
			DeniedHandler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
			},
		},
	)

	// Register the APIs
	RegisterHTTPProxyRestAPI(authMiddleware)
	RegisterRedirectionRestAPI(authMiddleware)
	RegisterAccessRuleRestAPI(authMiddleware)
	RegisterPathRuleRestAPI(authMiddleware)
	RegisterStatisticalRestAPI(authMiddleware)
	RegisterStreamProxyRestAPI(authMiddleware)
	RegisterMDNSRestAPI(authMiddleware)
	RegisterStaticWebServerRestAPI(authMiddleware)
	RegisterPluginRestAPI(authMiddleware)
}

// registerPluginAPIRoute registers a plugin API route and logs any registration error
func registerPluginAPIRoute(authRouter *auth.PluginAuthMiddleware, endpoint string, handler http.HandlerFunc) {
	if err := authRouter.HandleFunc(endpoint, handler); err != nil {
		SystemWideLogger.PrintAndLog("plugin-api", "Failed to register plugin API endpoint "+endpoint, err)
	}
}
