package main

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/auth/sso/oauth2"
	"imuslab.com/zoraxy/mod/eventsystem"

	"github.com/gorilla/csrf"
	"imuslab.com/zoraxy/mod/access"
	"imuslab.com/zoraxy/mod/acme"
	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/auth/sso/forward"
	"imuslab.com/zoraxy/mod/auth/sso/zorxauth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbinc"
	"imuslab.com/zoraxy/mod/dockerux"
	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/dynamicproxy/redirection"
	"imuslab.com/zoraxy/mod/forwardproxy"
	"imuslab.com/zoraxy/mod/geodb"
	"imuslab.com/zoraxy/mod/info/hardwareinfo"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/info/logviewer"
	"imuslab.com/zoraxy/mod/info/shellexec"
	"imuslab.com/zoraxy/mod/info/usageinfo"
	"imuslab.com/zoraxy/mod/mdns"
	"imuslab.com/zoraxy/mod/mtls"
	"imuslab.com/zoraxy/mod/netstat"
	"imuslab.com/zoraxy/mod/pathrule"
	"imuslab.com/zoraxy/mod/plugins"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
	"imuslab.com/zoraxy/mod/retention"
	"imuslab.com/zoraxy/mod/sshprox"
	"imuslab.com/zoraxy/mod/statistic"
	"imuslab.com/zoraxy/mod/statistic/analytic"
	"imuslab.com/zoraxy/mod/streamproxy"
	"imuslab.com/zoraxy/mod/tlscert"
	"imuslab.com/zoraxy/mod/webserv"
)

/*
	Startup Sequence

	This function starts the startup sequence of all
	required modules. Their startup sequences are inter-dependent
	and must be started in a specific order.

	Don't touch this function unless you know what you are doing
*/

func startupSequence() {
	// Start a system wide logger and log viewer
	l, err := logger.NewLogger(LOG_PREFIX, *path_logFile)
	if err == nil {
		SystemWideLogger = l
	} else {
		panic(err)
	}

	if !*enableLog {
		// Disable file logging, use fmt logger instead
		l.Close()
		l, err = logger.NewFmtLogger()
		if err != nil {
			panic(err)
		}
		// Log files of previous runs are still subject to the data retention policy
		l.Prefix = LOG_PREFIX
		l.LogFolder = *path_logFile
		SystemWideLogger = l
		SystemWideLogger.Println("System wide logging is disabled, all logs will be printed to STDOUT only")
	} else {
		// Load log configuration from file
		logConfig, err := logger.LoadLogConfig(CONF_LOG_CONFIG)
		if err != nil {
			SystemWideLogger.Println("Failed to load log config, using defaults: " + err.Error())
			logConfig = &logger.LogConfig{
				Enabled:  false,
				MaxSize:  "0",
				Compress: true,
			}
		}

		// Apply the configuration
		if err := l.ApplyLogConfig(logConfig); err != nil {
			SystemWideLogger.Println("Failed to apply log config: " + err.Error())
		}

		SystemWideLogger = l
		if !logConfig.Enabled {
			SystemWideLogger.Println("Log rotation is disabled")
		} else {
			SystemWideLogger.Println("Log rotation is enabled, max log file size " + logConfig.MaxSize)
		}
		SystemWideLogger.Println("System wide logging is enabled")
	}

	LogViewer = logviewer.NewLogViewer(&logviewer.ViewerOption{
		RootFolder: *path_logFile,
	})

	// Create database
	backendType := database.GetRecommendedBackendType()
	switch *databaseBackend {
	case "leveldb":
		backendType = dbinc.BackendLevelDB
	case "boltdb":
		backendType = dbinc.BackendBoltDB
	}
	l.PrintAndLog("database", "Using "+backendType.String()+" as the database backend", nil)
	db, err := database.NewDatabase(*path_database, backendType)
	if err != nil {
		log.Fatal(err)
	}
	sysdb = db
	// Create tables for the database
	if err := sysdb.NewTable("settings"); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to create database table", err)
	}

	// Create tmp folder and conf folder
	if err := os.MkdirAll(TMP_FOLDER, 0o775); err != nil {
		SystemWideLogger.PrintAndLog("startup", "Failed to create runtime folder", err)
	}
	if err := os.MkdirAll(CONF_HTTP_PROXY, 0o775); err != nil {
		SystemWideLogger.PrintAndLog("startup", "Failed to create runtime folder", err)
	}

	// Create an auth agent
	sessionKey, err := auth.GetSessionKey(sysdb, SystemWideLogger)
	if err != nil {
		log.Fatal(err)
	}
	authAgent = auth.NewAuthenticationAgent(SYSTEM_NAME, []byte(sessionKey), sysdb, true, SystemWideLogger, func(w http.ResponseWriter, r *http.Request) {
		// Not logged in. Redirecting to login page
		http.Redirect(w, r, "/login.html", http.StatusTemporaryRedirect)
	})

	// Create an API key manager for plugin authentication
	pluginApiKeyManager = auth.NewAPIKeyManager()

	// Create a TLS certificate manager
	tlsCertManager, err = tlscert.NewManager(CONF_CERT_STORE, SystemWideLogger)
	if err != nil {
		panic(err)
	}

	// Create the mTLS client CA store
	mtlsManager, err = mtls.NewManager(CONF_MTLS_CA_STORE, SystemWideLogger)
	if err != nil {
		panic(err)
	}

	// Create a redirection rule table
	if err := db.NewTable("redirect"); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to create database table", err)
	}
	redirectAllowRegexp := false
	if err := db.Read("redirect", "regex", &redirectAllowRegexp); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to read database setting", err)
	}
	redirectCaseSensitive := false
	if err := db.Read("redirect", "case_sensitive", &redirectCaseSensitive); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to read database setting", err)
	}
	redirectTable, err = redirection.NewRuleTable(CONF_REDIRECTION, redirectAllowRegexp, redirectCaseSensitive, SystemWideLogger)
	if err != nil {
		panic(err)
	}

	// Create a geodb store
	geodbStore, err = geodb.NewGeoDb(sysdb, &geodb.StoreOptions{
		AllowSlowIpv4LookUp:          !*enableHighSpeedGeoIPLookup,
		AllowSlowIpv6Lookup:          !*enableHighSpeedGeoIPLookup,
		Logger:                       SystemWideLogger,
		SlowLookupCacheClearInterval: GEODB_CACHE_CLEAR_INTERVAL * time.Minute,
		ExternalGeoDBFolder:          CONF_GEODB_PATH,
	})
	if err != nil {
		panic(err)
	}

	// Create a load balancer
	loadBalancer = loadbalance.NewLoadBalancer(&loadbalance.Options{
		SystemUUID: nodeUUID,
		Geodb:      geodbStore,
		Logger:     SystemWideLogger,
	})

	// Create the access controller
	accessController, err = access.NewAccessController(&access.Options{
		Database:           sysdb,
		GeoDB:              geodbStore,
		ConfigFolder:       CONF_ACCESS_RULE,
		TrustedProxiesFile: CONF_TRUSTED_PROXIES,
	})
	if err != nil {
		panic(err)
	}

	// Create authentication providers
	forwardAuthRouter = forward.NewAuthRouter(&forward.AuthRouterOptions{
		Address:  "",
		Logger:   SystemWideLogger,
		Database: sysdb,
	})

	oauth2Router = oauth2.NewOAuth2Router(&oauth2.OAuth2RouterOptions{
		Logger:   SystemWideLogger,
		Database: sysdb,
	})

	zorxAuthRouter = zorxauth.NewAuthRouter(sysdb, SystemWideLogger)

	// Create a statistic collector
	statisticCollector, err = statistic.NewStatisticCollector(statistic.CollectorOption{
		Database:             sysdb,
		MaxEntriesPerStatMap: *statsMaxEntriesPerMap,
	})
	if err != nil {
		panic(err)
	}
	statisticCollector.SetAutoSave(STATISTIC_AUTO_SAVE_INTERVAL)

	// Apply the data retention policy to the statistics and logs
	retentionManager = retention.NewManager(&retention.Options{
		ConfigFile: CONF_DATA_RETENTION,
		Statistics: statisticCollector,
		Logger:     SystemWideLogger,
	})

	// Start the static web server
	staticWebServer = webserv.NewWebServer(&webserv.WebServerOptions{
		Sysdb:                  sysdb,
		Port:                   strconv.Itoa(WEBSERV_DEFAULT_PORT), // Default Port
		WebRoot:                *path_webserver,
		EnableDirectoryListing: true,
		EnableWebDAV:           false,  // WebDAV disabled by default, can be enabled via UI
		WebDAVPort:             "5488", // Default WebDAV port
		Logger:                 SystemWideLogger,
		AuthAgent:              authAgent,
	})
	// Restore the web server to previous shutdown state
	staticWebServer.RestorePreviousState()

	// Create the error page template manager, templates are stored in the web root templates folder
	errorPageManager = errorpage.NewManager(&errorpage.Options{
		TemplateDir: filepath.Join(*path_webserver, "templates"),
		ConfigFile:  CONF_ERROR_PAGES,
		Logger:      SystemWideLogger,
	})

	// Create a netstat buffer
	netstatBuffers, err = netstat.NewNetStatBuffer(300, SystemWideLogger)
	if err != nil {
		SystemWideLogger.PrintAndLog("Network", "Failed to load network statistic info", err)
		panic(err)
	}

	// Start the status page host resource monitors
	// CPU / RAM usage is sampled once per second in the background so the
	// dashboard API can return cached values without blocking
	shellexec.SetDockerMode(*runningInDocker) // Docker images ship sh but not bash
	usageinfo.StartBackgroundMonitor()
	hardwareinfo.SetLogger(SystemWideLogger)
	hardwareinfo.StartHostInfoCache()
	initDashboardBandwidthTracker()

	/*
		Path Rules

		This section of starutp script start the path rules where
		user can define their own routing logics
	*/

	pathRuleHandler = pathrule.NewPathRuleHandler(&pathrule.Options{
		Enabled:      false,
		ConfigFolder: CONF_PATH_RULE,
	})

	/*
		MDNS Discovery Service

		This discover nearby ArozOS Nodes or other services
		that provide mDNS discovery with domain (e.g. Synology NAS)
	*/

	if *allowMdnsScanning {
		portInt, err := strconv.Atoi(strings.Split(*webUIPort, ":")[1])
		if err != nil {
			portInt = 8000
		}

		hostName := *mdnsName
		if hostName == "" {
			hostName = MDNS_HOSTNAME_PREFIX + nodeUUID
		} else {
			// Trim off the suffix
			hostName = strings.TrimSuffix(hostName, ".local")
		}

		mdnsScanner, err = mdns.NewMDNS(mdns.NetworkHost{
			HostName:     hostName,
			Port:         portInt,
			Domain:       MDNS_IDENTIFY_DOMAIN,
			Model:        MDNS_IDENTIFY_DEVICE_TYPE,
			UUID:         nodeUUID,
			Vendor:       MDNS_IDENTIFY_VENDOR,
			BuildVersion: SYSTEM_VERSION,
		}, "")
		if err != nil {
			SystemWideLogger.Println("Unable to startup mDNS service. Disabling mDNS services")
		} else {
			// Start initial scanning
			go func() {
				hosts := mdnsScanner.Scan(MDNS_SCAN_TIMEOUT, "")
				previousmdnsScanResults = hosts
				SystemWideLogger.Println("mDNS Startup scan completed")
			}()

			// Create a ticker to update mDNS results every 5 minutes
			ticker := time.NewTicker(MDNS_SCAN_UPDATE_INTERVAL * time.Minute)
			stopChan := make(chan bool)
			go func() {
				for {
					select {
					case <-stopChan:
						ticker.Stop()
					case <-ticker.C:
						hosts := mdnsScanner.Scan(MDNS_SCAN_TIMEOUT, "")
						previousmdnsScanResults = hosts
						SystemWideLogger.Println("mDNS scan result updated")
					}
				}
			}()
			mdnsTickerStop = stopChan
		}
	}

	// Create WebSSH Manager
	webSshManager = sshprox.NewSSHProxyManager()

	// Create TCP Proxy Manager
	streamProxyManager, err = streamproxy.NewStreamProxy(&streamproxy.Options{
		AccessControlHandler: accessController.DefaultAccessRule.AllowConnectionAccess,
		AccessController:     accessController,
		ConfigStore:          CONF_STREAM_PROXY,
		Logger:               SystemWideLogger,
	})
	if err != nil {
		panic(err)
	}

	// Create WoL MAC storage table
	if err := sysdb.NewTable("wolmac"); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to create database table", err)
	}

	// Create an analytic loader
	AnalyticLoader = analytic.NewDataLoader(sysdb, statisticCollector)

	// Create basic forward proxy
	if err := sysdb.NewTable("fwdproxy"); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to create database table", err)
	}
	fwdProxyEnabled := false
	fwdProxyPort := 5587
	if err := sysdb.Read("fwdproxy", "port", &fwdProxyPort); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to read database setting", err)
	}
	if err := sysdb.Read("fwdproxy", "enabled", &fwdProxyEnabled); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to read database setting", err)
	}
	forwardProxy = forwardproxy.NewForwardProxy(sysdb, fwdProxyPort, SystemWideLogger)
	if fwdProxyEnabled {
		SystemWideLogger.PrintAndLog("Forward Proxy", "HTTP Forward Proxy Listening on :"+strconv.Itoa(forwardProxy.Port), nil)
		if err := forwardProxy.Start(); err != nil {
			SystemWideLogger.PrintAndLog("Forward Proxy", "Failed to start HTTP Forward Proxy", err)
		}
	}

	/*
		ACME API

		Obtaining certificates from ACME Server
	*/
	//Create a table just to store acme related preferences
	if err := sysdb.NewTable("acmepref"); err != nil {
		SystemWideLogger.PrintAndLog("database", "Failed to create database table", err)
	}
	acmeHandler = initACME()
	acmeAutoRenewer, err = acme.NewAutoRenewer(
		ACME_AUTORENEW_CONFIG_PATH,
		CONF_CERT_STORE,
		int64(*acmeAutoRenewInterval),
		*acmeCertAutoRenewDays,
		acmeHandler,
		SystemWideLogger,
	)
	if err != nil {
		log.Fatal(err)
	}

	/*
		Plugin Manager
	*/
	pluginFolder := *path_plugin
	pluginFolder = strings.TrimSuffix(pluginFolder, "/")

	ZoraxyPort := 8000
	ZoraxyAddrPort, err := netip.ParseAddrPort(*webUIPort)
	if err != nil {
		// check for ":<port>" parameter
		webUIPortNoPrefix, hadPrefix := strings.CutPrefix(*webUIPort, ":")
		if hadPrefix {
			ZoraxyAddrPort, err = netip.ParseAddrPort("0.0.0.0:" + webUIPortNoPrefix)
		}
	}

	if err == nil && ZoraxyAddrPort.IsValid() && ZoraxyAddrPort.Port() > 0 {
		ZoraxyPort = int(ZoraxyAddrPort.Port())
	} else {
		SystemWideLogger.PrintAndLog("plugin-manager", fmt.Sprintf("Could not set port for plugin communication (webUI/-port); fallback to default port '%d'", ZoraxyPort), err)
	}

	pluginManager = plugins.NewPluginManager(&plugins.ManagerOptions{
		PluginDir:          pluginFolder,
		Database:           sysdb,
		Logger:             SystemWideLogger,
		PluginGroupsConfig: CONF_PLUGIN_GROUPS,
		APIKeyManager:      pluginApiKeyManager,
		ZoraxyPort:         ZoraxyPort,
		CSRFTokenGen: func(r *http.Request) string {
			return csrf.Token(r)
		},
		SystemConst: &zoraxy_plugin.RuntimeConstantValue{
			ZoraxyVersion:    SYSTEM_VERSION,
			ZoraxyUUID:       nodeUUID,
			DevelopmentBuild: *development_build,
		},
		/* Plugin Store URLs */
		PluginStoreURLs: []string{
			"https://raw.githubusercontent.com/aroz-online/zoraxy-official-plugins/refs/heads/main/directories/index2.json",
			// TO BE ADDED
		},
		/* Developer Options */
		EnableHotReload:   *development_build, // Default to true if development build
		HotReloadInterval: 5,                  // seconds
	})

	/*
		Event Manager
	*/
	eventsystem.InitEventSystem(SystemWideLogger)

	// Sync latest plugin list from the plugin store
	go func() {
		err = pluginManager.UpdateDownloadablePluginList()
		if err != nil {
			SystemWideLogger.PrintAndLog("plugin-manager", "Failed to sync plugin list from plugin store", err)
		} else {
			SystemWideLogger.PrintAndLog("plugin-manager", "Plugin list synced from plugin store", nil)
		}
	}()

	err = pluginManager.LoadPluginsFromDisk()
	if err != nil {
		SystemWideLogger.PrintAndLog("plugin-manager", "Failed to load plugins", err)
	}

	/* Docker UX Optimizer */
	if runtime.GOOS == "windows" && *runningInDocker {
		SystemWideLogger.PrintAndLog("warning", "Invalid start flag combination: docker=true && runtime.GOOS == windows. Running in docker UX development mode.", nil)
	}
	DockerUXOptimizer = dockerux.NewDockerOptimizer(*runningInDocker, SystemWideLogger)
}

/* Finalize Startup Sequence */
// This sequence start after everything is initialized
func finalSequence() {
	if dynamicProxyRouter == nil {
		SystemWideLogger.Println("Reverse proxy failed to initialize; skipping final startup sequence")
		return
	}
	// Start ACME renew agent
	acmeRegisterSpecialRoutingRule()

	// Inject routing rules
	registerBuildInRoutingRules()

	// Set the host specific TLS behavior resolver for resolving TLS behavior for each hostname
	tlsCertManager.SetHostSpecificTlsBehavior(dynamicProxyRouter.ResolveHostSpecificTlsBehaviorForHostname)

	if acmeAutoRenewer.RenewerConfig.Enabled {
		go func() {
			if _, err := acmeAutoRenewer.CheckAndRenewCertificates(); err != nil {
				SystemWideLogger.PrintAndLog("ACME", "Failed to check and renew certificates", err)
			}
		}()
	}
}

/* Shutdown Sequence */
func ShutdownSeq() {
	SystemWideLogger.Println("Shutting down " + SYSTEM_NAME)
	// A reload must not run while the parts it uses are closing
	stopReloadTrigger()
	SystemWideLogger.Println("Closing Netstats Listener")
	if netstatBuffers != nil {
		netstatBuffers.Close()
	}

	if retentionManager != nil {
		SystemWideLogger.Println("Stopping data retention cleanup")
		retentionManager.Close()
	}

	SystemWideLogger.Println("Closing Statistic Collector")
	if statisticCollector != nil {
		statisticCollector.Close()
	}

	SystemWideLogger.Println("Saving dashboard bandwidth counters")
	if dashboardBandwidth != nil {
		dashboardBandwidth.Close()
	}

	if mdnsTickerStop != nil {
		SystemWideLogger.Println("Stopping mDNS Discoverer (might take a few minutes)")
		// Stop the mdns service
		mdnsTickerStop <- true
	}
	if mdnsScanner != nil {
		mdnsScanner.Close()
	}

	SystemWideLogger.Println("Shutting down load balancer")
	if loadBalancer != nil {
		loadBalancer.Close()
	}

	SystemWideLogger.Println("Closing Certificates Auto Renewer")
	if acmeAutoRenewer != nil {
		acmeAutoRenewer.Close()
	}

	if accessController != nil {
		SystemWideLogger.Println("Closing Access Controller")
		accessController.Close()
	}

	if geodbStore != nil {
		SystemWideLogger.Println("Closing Geo-IP Database")
		geodbStore.Close()
	}

	// Close the zorxauth router to save browser sessions
	if zorxAuthRouter != nil {
		SystemWideLogger.Println("Shutting down Zoraxy Auth Router")
		zorxAuthRouter.Close()
	}

	// Close the plugin manager
	SystemWideLogger.Println("Shutting down plugin manager")
	if pluginManager != nil {
		pluginManager.Close()
	}

	// Remove the tmp folder
	SystemWideLogger.Println("Cleaning up tmp files")
	if err := os.RemoveAll(TMP_FOLDER); err != nil {
		SystemWideLogger.PrintAndLog("startup", "Failed to clean up tmp folder", err)
	}

	// Close database
	SystemWideLogger.Println("Stopping system database")
	sysdb.Close()

	// Close logger
	SystemWideLogger.Println("Closing system wide logger")
	SystemWideLogger.Close()
}
