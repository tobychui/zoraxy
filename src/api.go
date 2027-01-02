package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/pprof"

	"imuslab.com/zoraxy/mod/acme/acmedns"
	"imuslab.com/zoraxy/mod/acme/acmewizard"
	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy/domainsniff"
	"imuslab.com/zoraxy/mod/info/hardwareinfo"
	"imuslab.com/zoraxy/mod/ipscan"
	"imuslab.com/zoraxy/mod/netstat"
	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	API.go

	This file contains all the API called by the web management interface

	**Important Notes**
	If you are adding new plugin api, add them in plugin_api.go instead of this file
*/

// Register the APIs for HTTP proxy management functions
func RegisterHTTPProxyAPIs(authRouter *auth.RouterDef) {
	/* Reverse Proxy Settings & Status */
	registerAPIRoute(authRouter, "/api/proxy/enable", ReverseProxyHandleOnOff)
	registerAPIRoute(authRouter, "/api/proxy/add", ReverseProxyHandleAddEndpoint)
	registerAPIRoute(authRouter, "/api/proxy/status", ReverseProxyStatus)
	registerAPIRoute(authRouter, "/api/proxy/toggle", ReverseProxyToggleRuleSet)
	registerAPIRoute(authRouter, "/api/proxy/list", ReverseProxyList)
	registerAPIRoute(authRouter, "/api/proxy/listTags", ReverseProxyListTags)
	registerAPIRoute(authRouter, "/api/proxy/detail", ReverseProxyListDetail)
	registerAPIRoute(authRouter, "/api/proxy/edit", ReverseProxyHandleEditEndpoint)
	registerAPIRoute(authRouter, "/api/proxy/setTags", ReverseProxyHandleSetTags)
	registerAPIRoute(authRouter, "/api/proxy/setAlias", ReverseProxyHandleAlias)
	registerAPIRoute(authRouter, "/api/proxy/setTlsConfig", ReverseProxyHandleSetTlsConfig)
	registerAPIRoute(authRouter, "/api/proxy/setHostname", ReverseProxyHandleSetHostname)
	registerAPIRoute(authRouter, "/api/proxy/del", DeleteProxyEndpoint)
	registerAPIRoute(authRouter, "/api/proxy/updateCredentials", UpdateProxyBasicAuthCredentials)
	registerAPIRoute(authRouter, "/api/proxy/listeningPorts/get", HandleGetListeningPorts)
	registerAPIRoute(authRouter, "/api/proxy/listeningPorts/set", HandleSetListeningPorts)
	registerAPIRoute(authRouter, "/api/proxy/listeningPorts/list", HandleListSecondaryListeners)
	registerAPIRoute(authRouter, "/api/proxy/tlscheck", domainsniff.HandleCheckSiteSupportTLS)
	registerAPIRoute(authRouter, "/api/proxy/setIncoming", HandleIncomingPortSet)
	registerAPIRoute(authRouter, "/api/proxy/useHttpsRedirect", HandleUpdateHttpsRedirect)
	registerAPIRoute(authRouter, "/api/proxy/listenPort80", HandleUpdatePort80Listener)
	registerAPIRoute(authRouter, "/api/proxy/requestIsProxied", HandleManagementProxyCheck)
	registerAPIRoute(authRouter, "/api/proxy/developmentMode", HandleDevelopmentModeChange)
	registerAPIRoute(authRouter, "/api/proxy/proxyProtocol", HandleProxyProtocolChange)
	registerAPIRoute(authRouter, "/api/proxy/quic", HandleQuicToggle)
	registerAPIRoute(authRouter, "/api/proxy/timeouts", HandleGlobalProxyTimeoutSettings)
	/* Reverse proxy upstream (load balance) */
	registerAPIRoute(authRouter, "/api/proxy/upstream/list", ReverseProxyUpstreamList)
	registerAPIRoute(authRouter, "/api/proxy/upstream/add", ReverseProxyUpstreamAdd)
	registerAPIRoute(authRouter, "/api/proxy/upstream/setPriority", ReverseProxyUpstreamSetPriority)
	registerAPIRoute(authRouter, "/api/proxy/upstream/update", ReverseProxyUpstreamUpdate)
	registerAPIRoute(authRouter, "/api/proxy/upstream/remove", ReverseProxyUpstreamDelete)
	/* Reverse proxy virtual directory */
	registerAPIRoute(authRouter, "/api/proxy/vdir/list", ReverseProxyListVdir)
	registerAPIRoute(authRouter, "/api/proxy/vdir/add", ReverseProxyAddVdir)
	registerAPIRoute(authRouter, "/api/proxy/vdir/del", ReverseProxyDeleteVdir)
	registerAPIRoute(authRouter, "/api/proxy/vdir/edit", ReverseProxyEditVdir)
	registerAPIRoute(authRouter, "/api/proxy/vdir/bulkForwardAuth", ReverseProxyBulkApplyVdirByForwardAuth)
	/* Reverse proxy user-defined header */
	registerAPIRoute(authRouter, "/api/proxy/header/list", HandleCustomHeaderList)
	registerAPIRoute(authRouter, "/api/proxy/header/add", HandleCustomHeaderAdd)
	registerAPIRoute(authRouter, "/api/proxy/header/remove", HandleCustomHeaderRemove)
	registerAPIRoute(authRouter, "/api/proxy/header/handleHSTS", HandleHSTSState)
	registerAPIRoute(authRouter, "/api/proxy/header/handleHopByHop", HandleHopByHop)
	registerAPIRoute(authRouter, "/api/proxy/header/handleUserAgent", HandleUserAgent)
	registerAPIRoute(authRouter, "/api/proxy/header/handleHostOverwrite", HandleHostOverwrite)
	registerAPIRoute(authRouter, "/api/proxy/header/handlePermissionPolicy", HandlePermissionPolicy)
	registerAPIRoute(authRouter, "/api/proxy/header/handleWsHeaderBehavior", HandleWsHeaderBehavior)
	/* Reverse proxy auth related */
	registerAPIRoute(authRouter, "/api/proxy/auth/exceptions/list", ListProxyBasicAuthExceptionPaths)
	registerAPIRoute(authRouter, "/api/proxy/auth/exceptions/add", AddProxyBasicAuthExceptionPaths)
	registerAPIRoute(authRouter, "/api/proxy/auth/exceptions/delete", RemoveProxyBasicAuthExceptionPaths)
	/* ZorxAuth SSO per-endpoint exception rules */
	registerAPIRoute(authRouter, "/api/proxy/auth/zorxauth/exceptions/list", ListProxyZorxAuthExceptionRules)
	registerAPIRoute(authRouter, "/api/proxy/auth/zorxauth/exceptions/add", AddProxyZorxAuthExceptionRule)
	registerAPIRoute(authRouter, "/api/proxy/auth/zorxauth/exceptions/delete", RemoveProxyZorxAuthExceptionRule)
}

// Register the APIs for error page template management
func RegisterErrorPageAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/errorpage/templates/list", errorPageManager.HandleListTemplates)
	registerAPIRoute(authRouter, "/api/errorpage/templates/read", errorPageManager.HandleReadTemplate)
	registerAPIRoute(authRouter, "/api/errorpage/templates/save", errorPageManager.HandleSaveTemplate)
	registerAPIRoute(authRouter, "/api/errorpage/templates/delete", errorPageManager.HandleDeleteTemplate)
	registerAPIRoute(authRouter, "/api/errorpage/templates/rename", errorPageManager.HandleRenameTemplate)
	registerAPIRoute(authRouter, "/api/errorpage/actions/list", errorPageManager.HandleListActions)
	registerAPIRoute(authRouter, "/api/errorpage/actions/assign", errorPageManager.HandleAssignTemplate)
	registerAPIRoute(authRouter, "/api/errorpage/builtin", errorPageManager.HandleGetBuiltinTemplate)
}

// Register the APIs for TLS / SSL certificate management functions
func RegisterTLSAPIs(authRouter *auth.RouterDef) {
	// Global certificate settings
	registerAPIRoute(authRouter, "/api/cert/tls", handleToggleTLSProxy)
	registerAPIRoute(authRouter, "/api/cert/tlsMinVersion", handleSetTlsMinVersion)
	registerAPIRoute(authRouter, "/api/cert/tlsCipherProfile", handleSetTlsCipherProfile)
	registerAPIRoute(authRouter, "/api/cert/resolve", handleCertTryResolve)
	registerAPIRoute(authRouter, "/api/cert/setPreferredCertificate", handleSetDomainPreferredCertificate)

	// Certificate store functions
	registerAPIRoute(authRouter, "/api/cert/setDefault", tlsCertManager.SetCertAsDefault)
	registerAPIRoute(authRouter, "/api/cert/getCommonName", tlsCertManager.HandleGetCertCommonName)
	registerAPIRoute(authRouter, "/api/cert/upload", tlsCertManager.HandleCertUpload)
	registerAPIRoute(authRouter, "/api/cert/download", tlsCertManager.HandleCertDownload)
	registerAPIRoute(authRouter, "/api/cert/list", tlsCertManager.HandleListCertificate)
	registerAPIRoute(authRouter, "/api/cert/listdomains", tlsCertManager.HandleListDomains)
	registerAPIRoute(authRouter, "/api/cert/checkDefault", tlsCertManager.HandleDefaultCertCheck)
	registerAPIRoute(authRouter, "/api/cert/delete", tlsCertManager.HandleCertRemove)
	registerAPIRoute(authRouter, "/api/cert/selfsign", tlsCertManager.HandleSelfSignCertGenerate)

	// mTLS (client certificate authentication)
	registerAPIRoute(authRouter, "/api/mtls/list", handleMTLSListCA)
	registerAPIRoute(authRouter, "/api/mtls/add", handleMTLSAddCA)
	registerAPIRoute(authRouter, "/api/mtls/remove", handleMTLSRemoveCA)
	registerAPIRoute(authRouter, "/api/mtls/setHostConfig", handleMTLSSetHostConfig)
}

// Register the APIs for Authentication handlers like Forward Auth and OAUTH2
func RegisterAuthenticationHandlerAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/sso/forward-auth", forwardAuthRouter.HandleAPIOptions)
	registerAPIRoute(authRouter, "/api/sso/OAuth2", oauth2Router.HandleSetOAuth2Settings)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/provider", zorxAuthRouter.HandleAuthProviderSettings)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/gateway", zorxAuthRouter.HandleGatewaySettings)

	// Login page branding customization
	registerAPIRoute(authRouter, "/api/sso/zorxauth/customization", zorxAuthRouter.HandleCustomizationSettings)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/customization/upload", zorxAuthRouter.HandleCustomizationUpload)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/customization/reset", zorxAuthRouter.HandleCustomizationReset)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/customization/preview", zorxAuthRouter.HandleCustomizationPreview)
}

// Register ZorxAuth user management APIs separately from generic SSO provider settings routes
func RegisterZorxAuthUserManagementAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/list", zorxAuthRouter.HandleUsersList)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/create", zorxAuthRouter.HandleUserCreate)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/update", zorxAuthRouter.HandleUserUpdate)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/delete", zorxAuthRouter.HandleUserDelete)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/logoutAll", zorxAuthRouter.HandleLogoutAllUsers)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/disable2fa", zorxAuthRouter.HandleDisableUserTOTP)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/passkeys/list", zorxAuthRouter.HandleUserPasskeyList)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/users/passkeys/remove", zorxAuthRouter.HandleUserPasskeyRemove)

	// Group Policy management
	registerAPIRoute(authRouter, "/api/sso/zorxauth/grouppolicy/list", zorxAuthRouter.HandleGroupPolicyList)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/grouppolicy/create", zorxAuthRouter.HandleGroupPolicyCreate)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/grouppolicy/update", zorxAuthRouter.HandleGroupPolicyUpdate)
	registerAPIRoute(authRouter, "/api/sso/zorxauth/grouppolicy/delete", zorxAuthRouter.HandleGroupPolicyDelete)
}

// Register the APIs for redirection rules management functions
func RegisterRedirectionAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/redirect/list", handleListRedirectionRules)
	registerAPIRoute(authRouter, "/api/redirect/add", handleAddRedirectionRule)
	registerAPIRoute(authRouter, "/api/redirect/delete", handleDeleteRedirectionRule)
	registerAPIRoute(authRouter, "/api/redirect/edit", handleEditRedirectionRule)
	registerAPIRoute(authRouter, "/api/redirect/toggle", handleToggleRedirectionRuleEnable)
	registerAPIRoute(authRouter, "/api/redirect/regex", handleToggleRedirectRegexpSupport)
	registerAPIRoute(authRouter, "/api/redirect/case_sensitive", handleToggleRedirectCaseSensitivity)
}

// Register the APIs for access rules management functions
func RegisterAccessRuleAPIs(authRouter *auth.RouterDef) {
	/* Access Rules Settings & Status */
	registerAPIRoute(authRouter, "/api/access/list", handleListAccessRules)
	registerAPIRoute(authRouter, "/api/access/attach", handleAttachRuleToHost)
	registerAPIRoute(authRouter, "/api/access/create", handleCreateAccessRule)
	registerAPIRoute(authRouter, "/api/access/remove", handleRemoveAccessRule)
	registerAPIRoute(authRouter, "/api/access/update", handleUpadateAccessRule)
	/* Blacklist */
	registerAPIRoute(authRouter, "/api/blacklist/list", handleListBlacklisted)
	registerAPIRoute(authRouter, "/api/blacklist/country/add", handleCountryBlacklistAdd)
	registerAPIRoute(authRouter, "/api/blacklist/country/remove", handleCountryBlacklistRemove)
	registerAPIRoute(authRouter, "/api/blacklist/ip/add", handleIpBlacklistAdd)
	registerAPIRoute(authRouter, "/api/blacklist/ip/remove", handleIpBlacklistRemove)
	registerAPIRoute(authRouter, "/api/blacklist/enable", handleBlacklistEnable)
	/* Whitelist */
	registerAPIRoute(authRouter, "/api/whitelist/list", handleListWhitelisted)
	registerAPIRoute(authRouter, "/api/whitelist/country/add", handleCountryWhitelistAdd)
	registerAPIRoute(authRouter, "/api/whitelist/country/remove", handleCountryWhitelistRemove)
	registerAPIRoute(authRouter, "/api/whitelist/ip/add", handleIpWhitelistAdd)
	registerAPIRoute(authRouter, "/api/whitelist/ip/remove", handleIpWhitelistRemove)
	registerAPIRoute(authRouter, "/api/whitelist/enable", handleWhitelistEnable)
	registerAPIRoute(authRouter, "/api/whitelist/allowLocal", handleWhitelistAllowLoopback)
	registerAPIRoute(authRouter, "/api/whitelist/trustProxy", handleWhitelistTrustProxy)
	/* Quick Ban List */
	registerAPIRoute(authRouter, "/api/quickban/list", handleListQuickBan)
	/* Trusted Proxies */
	registerAPIRoute(authRouter, "/api/trustedproxy/list", handleListTrustedProxies)
	registerAPIRoute(authRouter, "/api/trustedproxy/add", handleAddTrustedProxy)
	registerAPIRoute(authRouter, "/api/trustedproxy/remove", handleRemoveTrustedProxy)
	registerAPIRoute(authRouter, "/api/trustedproxy/update", handleUpdateTrustedProxy)
	registerAPIRoute(authRouter, "/api/trustedproxy/bulkUpdate", handleBulkUpdateTrustedProxies)
	registerAPIRoute(authRouter, "/api/trustedproxy/reset", handleResetDefaultTrustedProxies)
}

// Register the APIs for path blocking rules management functions, WIP
func RegisterPathRuleAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/pathrule/add", pathRuleHandler.HandleAddBlockingPath)
	registerAPIRoute(authRouter, "/api/pathrule/list", pathRuleHandler.HandleListBlockingPath)
	registerAPIRoute(authRouter, "/api/pathrule/remove", pathRuleHandler.HandleRemoveBlockingPath)
}

// Register the APIs statistic anlysis and uptime monitoring functions
func RegisterStatisticalAPIs(authRouter *auth.RouterDef) {
	/* Traffic Summary */
	registerAPIRoute(authRouter, "/api/stats/summary", statisticCollector.HandleTodayStatLoad)
	registerAPIRoute(authRouter, "/api/stats/overview", HandleDashboardOverview)
	registerAPIRoute(authRouter, "/api/stats/trafficmap", HandleTrafficMapData)
	registerAPIRoute(authRouter, "/api/stats/countries", HandleCountryDistrSummary)
	registerAPIRoute(authRouter, "/api/stats/netstat", netstatBuffers.HandleGetNetworkInterfaceStats)
	registerAPIRoute(authRouter, "/api/stats/netstatgraph", netstatBuffers.HandleGetBufferedNetworkInterfaceStats)
	registerAPIRoute(authRouter, "/api/stats/listnic", netstat.HandleListNetworkInterfaces)
	/* Host System Information */
	registerAPIRoute(authRouter, "/api/stats/system", HandleSystemResourceUsage)
	registerAPIRoute(authRouter, "/api/sysinfo/cpu", hardwareinfo.CachedGetCPUInfo)
	registerAPIRoute(authRouter, "/api/sysinfo/ram", hardwareinfo.CachedGetRamInfo)
	registerAPIRoute(authRouter, "/api/sysinfo/drives", hardwareinfo.CachedGetDriveStat)
	registerAPIRoute(authRouter, "/api/sysinfo/nic", hardwareinfo.CachedIfconfig)
	registerAPIRoute(authRouter, "/api/sysinfo/usb", hardwareinfo.CachedGetUSB)
	/* Zoraxy Analytic */
	registerAPIRoute(authRouter, "/api/analytic/list", AnalyticLoader.HandleSummaryList)
	registerAPIRoute(authRouter, "/api/analytic/load", AnalyticLoader.HandleLoadTargetDaySummary)
	registerAPIRoute(authRouter, "/api/analytic/loadRange", AnalyticLoader.HandleLoadTargetRangeSummary)
	registerAPIRoute(authRouter, "/api/analytic/exportRange", AnalyticLoader.HandleRangeExport)
	registerAPIRoute(authRouter, "/api/analytic/resetRange", AnalyticLoader.HandleRangeReset)
	registerAPIRoute(authRouter, "/api/analytic/resetAll", AnalyticLoader.HandleResetAllStats)
	registerAPIRoute(authRouter, "/api/analytic/dashboard", AnalyticLoader.HandleDashboard)
	registerAPIRoute(authRouter, "/api/analytic/endpoints", AnalyticLoader.HandleEndpointDomains)
	/* UpTime Monitor */
	registerAPIRoute(authRouter, "/api/utm/list", HandleUptimeMonitorListing)
}

// Register the APIs for Stream (TCP / UDP) Proxy management functions
func RegisterStreamProxyAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/streamprox/config/add", streamProxyManager.HandleAddProxyConfig)
	registerAPIRoute(authRouter, "/api/streamprox/config/edit", streamProxyManager.HandleEditProxyConfigs)
	registerAPIRoute(authRouter, "/api/streamprox/config/list", streamProxyManager.HandleListConfigs)
	registerAPIRoute(authRouter, "/api/streamprox/config/start", streamProxyManager.HandleStartProxy)
	registerAPIRoute(authRouter, "/api/streamprox/config/stop", streamProxyManager.HandleStopProxy)
	registerAPIRoute(authRouter, "/api/streamprox/config/delete", streamProxyManager.HandleRemoveProxy)
	registerAPIRoute(authRouter, "/api/streamprox/config/status", streamProxyManager.HandleGetProxyStatus)
}

// Register the APIs for mDNS service management functions
func RegisterMDNSAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/mdns/list", HandleMdnsListing)
	registerAPIRoute(authRouter, "/api/mdns/discover", HandleMdnsScanning)
}

// Register the APIs for ACME and Auto Renewer management functions
func RegisterACMEAndAutoRenewerAPIs(authRouter *auth.RouterDef) {
	/* ACME Core */
	registerAPIRoute(authRouter, "/api/acme/listExpiredDomains", acmeHandler.HandleGetExpiredDomains)
	registerAPIRoute(authRouter, "/api/acme/obtainCert", AcmeCheckAndHandleRenewCertificate)
	/* Auto Renewer */
	registerAPIRoute(authRouter, "/api/acme/autoRenew/enable", acmeAutoRenewer.HandleAutoRenewEnable)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/ca", HandleACMEPreferredCA)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/email", acmeAutoRenewer.HandleACMEEmail)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/setDomains", acmeAutoRenewer.HandleSetAutoRenewDomains)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/setEAB", acmeAutoRenewer.HanldeSetEAB)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/setDNS", acmeAutoRenewer.HandleSetDNS)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/listDomains", acmeAutoRenewer.HandleLoadAutoRenewDomains)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/renewPolicy", acmeAutoRenewer.HandleRenewPolicy)
	registerAPIRoute(authRouter, "/api/acme/autoRenew/renewNow", acmeAutoRenewer.HandleRenewNow)
	registerAPIRoute(authRouter, "/api/acme/dns/providers", acmedns.HandleServeProvidersJson)
	/* ACME Wizard */
	registerAPIRoute(authRouter, "/api/acme/wizard", acmewizard.HandleGuidedStepCheck)
}

// Register the APIs for Static Web Server management functions
func RegisterStaticWebServerAPIs(authRouter *auth.RouterDef) {
	/* Static Web Server Controls */
	registerAPIRoute(authRouter, "/api/webserv/status", staticWebServer.HandleGetStatus)
	registerAPIRoute(authRouter, "/api/webserv/start", staticWebServer.HandleStartServer)
	registerAPIRoute(authRouter, "/api/webserv/stop", staticWebServer.HandleStopServer)
	registerAPIRoute(authRouter, "/api/webserv/setPort", HandleStaticWebServerPortChange)
	registerAPIRoute(authRouter, "/api/webserv/setDirList", staticWebServer.SetEnableDirectoryListing)
	registerAPIRoute(authRouter, "/api/webserv/disableListenAllInterface", staticWebServer.SetDisableListenToAllInterface)

	/* WebDAV Server Controls */
	registerAPIRoute(authRouter, "/api/webserv/webdav/start", staticWebServer.HandleStartWebDAV)
	registerAPIRoute(authRouter, "/api/webserv/webdav/stop", staticWebServer.HandleStopWebDAV)
	registerAPIRoute(authRouter, "/api/webserv/webdav/setPort", staticWebServer.HandleWebDAVPortChange)
	registerAPIRoute(authRouter, "/api/webserv/webdav/setUseCustomCredentials", staticWebServer.HandleSetUseCustomCredentials)
	registerAPIRoute(authRouter, "/api/webserv/webdav/setCustomCredentials", staticWebServer.HandleSetCustomCredentials)
}

// Register the APIs for Network Utilities functions
func RegisterNetworkUtilsAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/tools/ipscan", ipscan.HandleIpScan)
	registerAPIRoute(authRouter, "/api/tools/portscan", ipscan.HandleScanPort)
	registerAPIRoute(authRouter, "/api/tools/traceroute", netutils.HandleTraceRoute)
	registerAPIRoute(authRouter, "/api/tools/ping", netutils.HandlePing)
	registerAPIRoute(authRouter, "/api/tools/whois", netutils.HandleWhois)
	registerAPIRoute(authRouter, "/api/tools/webssh", HandleCreateProxySession)
	registerAPIRoute(authRouter, "/api/tools/websshSupported", HandleWebSshSupportCheck)
	registerAPIRoute(authRouter, "/api/tools/wol", HandleWakeOnLan)
	registerAPIRoute(authRouter, "/api/tools/fwdproxy/enable", forwardProxy.HandleToogle)
	registerAPIRoute(authRouter, "/api/tools/fwdproxy/port", forwardProxy.HandlePort)
}

func RegisterPluginAPIs(authRouter *auth.RouterDef) {
	registerAPIRoute(authRouter, "/api/plugins/list", pluginManager.HandleListPlugins)
	registerAPIRoute(authRouter, "/api/plugins/enable", pluginManager.HandleEnablePlugin)
	registerAPIRoute(authRouter, "/api/plugins/disable", pluginManager.HandleDisablePlugin)
	registerAPIRoute(authRouter, "/api/plugins/rebuild", pluginManager.HandleRebuildPlugin)
	registerAPIRoute(authRouter, "/api/plugins/icon", pluginManager.HandleLoadPluginIcon)
	registerAPIRoute(authRouter, "/api/plugins/info", pluginManager.HandlePluginInfo)

	registerAPIRoute(authRouter, "/api/plugins/groups/list", pluginManager.HandleListPluginGroups)
	registerAPIRoute(authRouter, "/api/plugins/groups/add", pluginManager.HandleAddPluginToGroup)
	registerAPIRoute(authRouter, "/api/plugins/groups/remove", pluginManager.HandleRemovePluginFromGroup)
	registerAPIRoute(authRouter, "/api/plugins/groups/deleteTag", pluginManager.HandleRemovePluginGroup)

	registerAPIRoute(authRouter, "/api/plugins/store/list", pluginManager.HandleListDownloadablePlugins)
	registerAPIRoute(authRouter, "/api/plugins/store/resync", pluginManager.HandleResyncPluginList)
	registerAPIRoute(authRouter, "/api/plugins/store/install", pluginManager.HandleInstallPlugin)
	registerAPIRoute(authRouter, "/api/plugins/store/uninstall", pluginManager.HandleUninstallPlugin)
	registerAPIRoute(authRouter, "/api/plugins/store/checkUpdates", pluginManager.HandleCheckPluginUpdates)
	registerAPIRoute(authRouter, "/api/plugins/store/update", pluginManager.HandleUpdatePlugin)
	registerAPIRoute(authRouter, "/api/plugins/store/sources", pluginManager.HandleListStoreSources)
	registerAPIRoute(authRouter, "/api/plugins/store/sources/add", pluginManager.HandleAddStoreSource)
	registerAPIRoute(authRouter, "/api/plugins/store/sources/remove", pluginManager.HandleRemoveStoreSource)

	// Developer options
	registerAPIRoute(authRouter, "/api/plugins/developer/enableAutoReload", pluginManager.HandleEnableHotReload)
	registerAPIRoute(authRouter, "/api/plugins/developer/setAutoReloadInterval", pluginManager.HandleSetHotReloadInterval)
}

// Register the APIs for Auth functions, due to scoping issue some functions are defined here
func RegisterAuthAPIs(requireAuth bool, targetMux *http.ServeMux) {
	targetMux.HandleFunc("/api/auth/login", authAgent.HandleLogin)
	targetMux.HandleFunc("/api/auth/logout", authAgent.HandleLogout)
	targetMux.HandleFunc("/api/auth/checkLogin", func(w http.ResponseWriter, r *http.Request) {
		if requireAuth {
			authAgent.CheckLogin(w, r)
		} else {
			utils.SendJSONResponse(w, "true")
		}
	})
	targetMux.HandleFunc("/api/auth/authEnabled", func(w http.ResponseWriter, r *http.Request) {
		// Report if the management interface authentication is enabled
		// so the UI can hide auth related elements (e.g. logout button) in noauth mode
		js, _ := json.Marshal(requireAuth)
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/username", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		js, _ := json.Marshal(username)
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/userCount", func(w http.ResponseWriter, r *http.Request) {
		js, _ := json.Marshal(authAgent.GetUserCounts())
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/register", func(w http.ResponseWriter, r *http.Request) {
		if authAgent.GetUserCounts() == 0 {
			// Allow register root admin
			authAgent.HandleRegisterWithoutEmail(w, r, func(username, reserved string) {})
		} else {
			// This function is disabled
			utils.SendErrorResponse(w, "Root management account already exists")
		}
	})
	targetMux.HandleFunc("/api/auth/changeUsername", authAgent.HandleChangeUsername)
	targetMux.HandleFunc("/api/auth/changePassword", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
			return
		}

		oldPassword, err := utils.PostPara(r, "oldPassword")
		if err != nil {
			utils.SendErrorResponse(w, "empty current password")
			return
		}
		newPassword, err := utils.PostPara(r, "newPassword")
		if err != nil {
			utils.SendErrorResponse(w, "empty new password")
			return
		}
		confirmPassword, _ := utils.PostPara(r, "confirmPassword")

		if newPassword != confirmPassword {
			utils.SendErrorResponse(w, "confirm password not match")
			return
		}

		// Check if the old password correct
		oldPasswordCorrect, _ := authAgent.ValidateUsernameAndPasswordWithReason(username, oldPassword)
		if !oldPasswordCorrect {
			utils.SendErrorResponse(w, "Invalid current password given")
			return
		}

		// Change the password of the root user
		if err := authAgent.UnregisterUser(username); err != nil {
			SystemWideLogger.PrintAndLog("api", "Failed to unregister user during password change", err)
		}
		if err := authAgent.CreateUserAccount(username, newPassword, ""); err != nil {
			SystemWideLogger.PrintAndLog("api", "Failed to recreate user account during password change", err)
		}
	})
}

/* Register all the APIs */
func initAPIs(targetMux *http.ServeMux) {
	authRouter := auth.NewManagedHTTPRouter(auth.RouterOption{
		AuthAgent:   authAgent,
		RequireAuth: requireAuth,
		TargetMux:   targetMux,
		DeniedHandler: func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
		},
	})

	// Register the standard web services URLs
	var staticWebRes http.Handler
	webFolderExists := utils.FileExists("web")
	if *development_build && !webFolderExists {
		fmt.Println("Warning: Development build is enabled but 'web' folder does not exist. Falling back to embedded static resources.")
		fmt.Println("If you are developing the web UI, please make sure to have the 'web' folder in the same directory as the executable for a better development experience with hot reload.")
	}
	if *development_build && webFolderExists {
		staticWebRes = http.FileServer(http.Dir("web/"))
	} else {
		subFS, err := fs.Sub(webres, "web")
		if err != nil {
			panic("Failed to strip 'web/' from embedded resources: " + err.Error())
		}
		staticWebRes = http.FileServer(http.FS(subFS))
	}

	// Add a layer of middleware for advance control
	advHandler := FSHandler(staticWebRes)
	targetMux.Handle("/", advHandler)

	// Register the APIs
	RegisterAuthAPIs(requireAuth, targetMux)
	RegisterHTTPProxyAPIs(authRouter)
	RegisterTLSAPIs(authRouter)
	RegisterAuthenticationHandlerAPIs(authRouter)
	RegisterZorxAuthUserManagementAPIs(authRouter)
	RegisterRedirectionAPIs(authRouter)
	RegisterAccessRuleAPIs(authRouter)
	RegisterPathRuleAPIs(authRouter)
	RegisterStatisticalAPIs(authRouter)
	RegisterStreamProxyAPIs(authRouter)
	RegisterMDNSAPIs(authRouter)
	RegisterNetworkUtilsAPIs(authRouter)
	RegisterACMEAndAutoRenewerAPIs(authRouter)
	RegisterStaticWebServerAPIs(authRouter)
	RegisterPluginAPIs(authRouter)
	RegisterErrorPageAPIs(authRouter)

	// Docker UX Optimizations
	registerAPIRoute(authRouter, "/api/docker/available", DockerUXOptimizer.HandleDockerAvailable)
	registerAPIRoute(authRouter, "/api/docker/containers", DockerUXOptimizer.HandleDockerContainersList)

	// Others
	targetMux.HandleFunc("/api/info/x", HandleZoraxyInfo)
	registerAPIRoute(authRouter, "/api/info/geoip", HandleGeoIpLookup)
	registerAPIRoute(authRouter, "/api/info/ipcheck", HandleIpAccessCheck)
	registerAPIRoute(authRouter, "/api/geodb/updateStatus", HandleGeoDBUpdateStatus)
	registerAPIRoute(authRouter, "/api/geodb/updateNow", HandleGeoDBUpdateNow)
	registerAPIRoute(authRouter, "/api/geodb/autoUpdate", HandleGeoDBAutoUpdate)
	registerAPIRoute(authRouter, "/api/conf/export", ExportConfigAsZip)
	registerAPIRoute(authRouter, "/api/conf/import", ImportConfigFromZip)
	registerAPIRoute(authRouter, "/api/log/list", LogViewer.HandleListLog)
	registerAPIRoute(authRouter, "/api/log/read", LogViewer.HandleReadLog)
	registerAPIRoute(authRouter, "/api/log/summary", LogViewer.HandleReadLogSummary)
	registerAPIRoute(authRouter, "/api/log/errors", LogViewer.HandleLogErrorSummary)
	registerAPIRoute(authRouter, "/api/log/rotate/trigger", SystemWideLogger.HandleDebugTriggerLogRotation)
	registerAPIRoute(authRouter, "/api/log/entries", LogViewer.HandleReadLogEntries)
	registerAPIRoute(authRouter, "/api/logger/config", handleLoggerConfig)
	registerAPIRoute(authRouter, "/api/logger/retention", retentionManager.HandlePolicy)

	// Debug
	registerAPIRoute(authRouter, "/api/info/pprof", pprof.Index)
}

// registerAPIRoute registers an API route and logs any registration error
func registerAPIRoute(authRouter *auth.RouterDef, endpoint string, handler func(http.ResponseWriter, *http.Request)) {
	if err := authRouter.HandleFunc(endpoint, handler); err != nil {
		SystemWideLogger.PrintAndLog("api", "Failed to register API endpoint "+endpoint, err)
	}
}
