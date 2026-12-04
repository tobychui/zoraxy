package main

/*
	Wrappers.go

	This script provide wrapping functions
	for modules that do not provide
	handler interface within the modules

	--- NOTES ---
	If your module have more than one layer
	or require state keeping, please move
	the abstraction up one layer into
	your own module. Do not keep state on
	the global scope other than single
	Manager instance
*/

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/mdns"
	"imuslab.com/zoraxy/mod/uptime"
	"imuslab.com/zoraxy/mod/utils"
	"imuslab.com/zoraxy/mod/wakeonlan"
)

/*
	Statistic Summary
*/

// TrafficMapUpstream represents an upstream node for the traffic flow diagram
type TrafficMapUpstream struct {
	Origin       string `json:"origin"`
	RequireTLS   bool   `json:"requireTLS"`
	RequestCount int    `json:"requestCount"`
	Weight       int    `json:"weight"`
	Inactive     bool   `json:"inactive"`
	// Child is true when this node is a concrete host matched by a wildcard
	// rule rather than a configured upstream (used by the diagram renderer).
	Child bool `json:"child,omitempty"`
}

// TrafficMapProxy represents a proxy rule node for the traffic flow diagram
type TrafficMapProxy struct {
	Domain       string               `json:"domain"`
	Disabled     bool                 `json:"disabled"`
	RequestCount int                  `json:"requestCount"`
	Upstreams    []*TrafficMapUpstream `json:"upstreams"`
}

// TrafficMapData is the top-level payload for the traffic flow diagram
type TrafficMapData struct {
	Proxies       []*TrafficMapProxy `json:"proxies"`
	TotalRequests int64              `json:"totalRequests"`
}

// lookupRuleCount returns today's request count for a proxy rule. Downstream
// stats are keyed by the real request host (e.g. 219-40000.ez.213470.xyz),
// while a wildcard rule is stored as *.ez.213470.xyz; an exact lookup would
// always be zero there, so sum every host matching the rule's pattern.
func lookupRuleCount(m *sync.Map, pattern string) int {
	if !strings.ContainsAny(pattern, "*?[") {
		if v, ok := m.Load(pattern); ok {
			if count, ok := v.(int); ok {
				return count
			}
		}
		return 0
	}
	total := 0
	m.Range(func(key, value interface{}) bool {
		host, _ := key.(string)
		if match, err := filepath.Match(pattern, host); err == nil && match {
			if count, ok := value.(int); ok {
				total += count
			}
		}
		return true
	})
	return total
}

// HandleTrafficMapData returns all proxy rules with per-rule and per-upstream
// traffic counts for today, used by the traffic flow diagram.
func HandleTrafficMapData(w http.ResponseWriter, r *http.Request) {
	result := TrafficMapData{
		Proxies:       []*TrafficMapProxy{},
		TotalRequests: statisticCollector.DailySummary.TotalRequest,
	}

	// Helper to look up today's request count for a given key
	lookupCount := func(m *sync.Map, key string) int {
		if v, ok := m.Load(key); ok {
			if count, ok := v.(int); ok {
				return count
			}
		}
		return 0
	}

	dynamicProxyRouter.ProxyEndpoints.Range(func(_, value interface{}) bool {
		ep := value.(*dynamicproxy.ProxyEndpoint)
		proxyNode := &TrafficMapProxy{
			Domain:       ep.RootOrMatchingDomain,
			Disabled:     ep.Disabled,
			RequestCount: lookupRuleCount(statisticCollector.DailySummary.DownstreamHostnames, ep.RootOrMatchingDomain),
			Upstreams:    []*TrafficMapUpstream{},
		}

		// For a wildcard rule, expand the concrete hosts that actually matched it
		// today and show each as a child node below the rule with its own count.
		if strings.ContainsAny(ep.RootOrMatchingDomain, "*?[") {
			children := []struct {
				host  string
				count int
			}{}
			statisticCollector.DailySummary.DownstreamHostnames.Range(func(key, val interface{}) bool {
				host, _ := key.(string)
				count, _ := val.(int)
				if match, err := filepath.Match(ep.RootOrMatchingDomain, host); err == nil && match && host != ep.RootOrMatchingDomain {
					children = append(children, struct {
						host  string
						count int
					}{host, count})
				}
				return true
			})
			sort.Slice(children, func(i, j int) bool { return children[i].count > children[j].count })
			for _, c := range children {
				proxyNode.Upstreams = append(proxyNode.Upstreams, &TrafficMapUpstream{
					Origin:       c.host,
					RequestCount: c.count,
					Child:        true,
				})
			}
		}

		for _, upstream := range ep.ActiveOrigins {
			proxyNode.Upstreams = append(proxyNode.Upstreams, &TrafficMapUpstream{
				Origin:       upstream.OriginIpOrDomain,
				RequireTLS:   upstream.RequireTLS,
				RequestCount: lookupCount(statisticCollector.DailySummary.UpstreamHostnames, upstream.OriginIpOrDomain),
				Weight:       upstream.Weight,
				Inactive:     false,
			})
		}
		for _, upstream := range ep.InactiveOrigins {
			proxyNode.Upstreams = append(proxyNode.Upstreams, &TrafficMapUpstream{
				Origin:       upstream.OriginIpOrDomain,
				RequireTLS:   upstream.RequireTLS,
				RequestCount: lookupCount(statisticCollector.DailySummary.UpstreamHostnames, upstream.OriginIpOrDomain),
				Weight:       upstream.Weight,
				Inactive:     true,
			})
		}

		result.Proxies = append(result.Proxies, proxyNode)
		return true
	})

	js, _ := json.Marshal(result)
	utils.SendJSONResponse(w, string(js))
}

// Handle conversion of statistic daily summary to country summary
func HandleCountryDistrSummary(w http.ResponseWriter, r *http.Request) {
	requestClientCountry := map[string]int{}
	statisticCollector.DailySummary.RequestClientIp.Range(func(key, value interface{}) bool {
		//Get this client country of original
		clientIp := key.(string)
		//requestCount := value.(int)

		ci, err := geodbStore.ResolveCountryCodeFromIP(clientIp)
		if err != nil {
			return true
		}

		isoCode := ci.CountryIsoCode
		if isoCode == "" {
			//local or reserved addr
			isoCode = "local"
		}
		uc, ok := requestClientCountry[isoCode]
		if !ok {
			//Create the counter
			requestClientCountry[isoCode] = 1
		} else {
			requestClientCountry[isoCode] = uc + 1
		}
		return true
	})

	js, _ := json.Marshal(requestClientCountry)
	utils.SendJSONResponse(w, string(js))
}

/*
	Up Time Monitor
*/

// Update uptime monitor targets after rules updated
// See https://github.com/tobychui/zoraxy/issues/77
func UpdateUptimeMonitorTargets() {
	if uptimeMonitor != nil {
		uptimeMonitor.SetTargets(GetUptimeTargetsFromReverseProxyRules(dynamicProxyRouter))
		uptimeMonitor.CleanRecords()
		go func() {
			uptimeMonitor.ExecuteUptimeCheck()
		}()

		SystemWideLogger.PrintAndLog("uptime-monitor", "Uptime monitor config updated", nil)
	}
}

// Generate uptime monitor targets from reverse proxy rules
func GetUptimeTargetsFromReverseProxyRules(dp *dynamicproxy.Router) []*uptime.Target {
	hosts := dp.GetProxyEndpointsAsMap()

	UptimeTargets := []*uptime.Target{}
	for hostid, target := range hosts {
		if target.Disabled || target.DisableUptimeMonitor {
			//Skip those proxy rules that is disabled
			continue
		}
		isMultipleUpstreams := len(target.ActiveOrigins) > 1
		for i, origin := range target.ActiveOrigins {
			url := "http://" + origin.OriginIpOrDomain
			protocol := "http"
			if origin.RequireTLS {
				url = "https://" + origin.OriginIpOrDomain
				protocol = "https"
			}

			//Add the root url
			hostIdAndName := hostid
			if isMultipleUpstreams {
				hostIdAndName = hostIdAndName + " (upstream:" + strconv.Itoa(i) + ")"
			}
			UptimeTargets = append(UptimeTargets, &uptime.Target{
				ID:                hostIdAndName,
				Name:              hostIdAndName,
				URL:               url,
				Protocol:          protocol,
				ProxyType:         uptime.ProxyType_Host,
				SkipTlsValidation: origin.SkipCertValidations,
				HealthCheckURI:    target.UptimeMonitorURI,
			})

			//Add each virtual directory into the list
			for _, vdir := range target.VirtualDirectories {
				url := "http://" + vdir.Domain
				protocol := "http"
				if origin.RequireTLS {
					url = "https://" + vdir.Domain
					protocol = "https"
				}
				//Add the root url
				UptimeTargets = append(UptimeTargets, &uptime.Target{
					ID:                hostid + vdir.MatchingPath,
					Name:              hostid + vdir.MatchingPath,
					URL:               url,
					Protocol:          protocol,
					ProxyType:         uptime.ProxyType_Vdir,
					SkipTlsValidation: origin.SkipCertValidations,
					HealthCheckURI:    target.UptimeMonitorURI,
				})

			}
		}
	}

	return UptimeTargets
}

// Handle rendering up time monitor data
func HandleUptimeMonitorListing(w http.ResponseWriter, r *http.Request) {
	if uptimeMonitor != nil {
		uptimeMonitor.HandleUptimeLogRead(w, r)
	} else {
		http.Error(w, "500 - Internal Server Error (Still initializing)", http.StatusInternalServerError)
		return
	}
}

/*
	Static Web Server
*/

// Handle port change, if root router is using internal static web server
// update the root router as well
func HandleStaticWebServerPortChange(w http.ResponseWriter, r *http.Request) {
	newPort, err := utils.PostInt(r, "port")
	if err != nil {
		utils.SendErrorResponse(w, "invalid port number given")
		return
	}

	if dynamicProxyRouter.Root.DefaultSiteOption == dynamicproxy.DefaultSite_InternalStaticWebServer {
		//Update the root site as well
		newDraftingRoot := dynamicProxyRouter.Root.Clone()

		newDraftingRoot.ActiveOrigins = []*loadbalance.Upstream{
			{
				OriginIpOrDomain:         "127.0.0.1:" + strconv.Itoa(newPort),
				RequireTLS:               false,
				SkipCertValidations:      false,
				SkipWebSocketOriginCheck: true,
				Weight:                   0,
			},
		}
		activatedNewRoot, err := dynamicProxyRouter.PrepareProxyRoute(newDraftingRoot)
		if err != nil {
			utils.SendErrorResponse(w, "unable to update root routing rule")
			return
		}

		//Replace the root
		dynamicProxyRouter.Root = activatedNewRoot

		SaveReverseProxyConfig(newDraftingRoot)
	}

	err = staticWebServer.ChangePort(strconv.Itoa(newPort))
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	utils.SendOK(w)
}

/*
	mDNS Scanning
*/

// Handle listing current registered mdns nodes
func HandleMdnsListing(w http.ResponseWriter, r *http.Request) {
	if mdnsScanner == nil {
		utils.SendErrorResponse(w, "mDNS scanner is disabled on this host")
		return
	}
	js, _ := json.Marshal(previousmdnsScanResults)
	utils.SendJSONResponse(w, string(js))
}

func HandleMdnsScanning(w http.ResponseWriter, r *http.Request) {
	if mdnsScanner == nil {
		utils.SendErrorResponse(w, "mDNS scanner is disabled on this host")
		return
	}
	domain, err := utils.PostPara(r, "domain")
	var hosts []*mdns.NetworkHost
	if err != nil {
		//Search for arozos node
		hosts = mdnsScanner.Scan(30, "")
		previousmdnsScanResults = hosts
	} else {
		//Search for other nodes
		hosts = mdnsScanner.Scan(30, domain)
	}

	js, _ := json.Marshal(hosts)
	utils.SendJSONResponse(w, string(js))
}

/*
	WAKE ON LAN

	Handle wake on LAN
	Support following methods
	/?set=xxx&name=xxx Record a new MAC address into the database
	/?wake=xxx Wake a server given its MAC address
	/?del=xxx Delete a server given its MAC address
	/ Default: list all recorded WoL MAC address
*/

func HandleWakeOnLan(w http.ResponseWriter, r *http.Request) {
	set, _ := utils.PostPara(r, "set")
	del, _ := utils.PostPara(r, "del")
	wake, _ := utils.PostPara(r, "wake")
	if set != "" {
		//Get the name of the describing server
		servername, err := utils.PostPara(r, "name")
		if err != nil {
			utils.SendErrorResponse(w, "invalid server name given")
			return
		}

		//Check if the given mac address is a valid mac address
		set = strings.TrimSpace(set)
		if !wakeonlan.IsValidMacAddress(set) {
			utils.SendErrorResponse(w, "invalid mac address given")
			return
		}

		//Store this into the database
		sysdb.Write("wolmac", set, servername)

		utils.SendOK(w)
	} else if wake != "" {
		//Wake the target up by MAC address
		if !wakeonlan.IsValidMacAddress(wake) {
			utils.SendErrorResponse(w, "invalid mac address given")
			return
		}

		SystemWideLogger.PrintAndLog("WoL", "Sending Wake on LAN magic packet to "+wake, nil)
		err := wakeonlan.WakeTarget(wake)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		utils.SendOK(w)
	} else if del != "" {
		if !wakeonlan.IsValidMacAddress(del) {
			utils.SendErrorResponse(w, "invalid mac address given")
			return
		}

		sysdb.Delete("wolmac", del)
		utils.SendOK(w)
	} else {
		//List all the saved WoL MAC Address
		entries, err := sysdb.ListTable("wolmac")
		if err != nil {
			utils.SendErrorResponse(w, "unknown error occured")
			return
		}

		type MacAddrRecord struct {
			ServerName string
			MacAddr    string
		}

		results := []*MacAddrRecord{}
		for _, keypairs := range entries {
			macAddr := string(keypairs[0])
			serverName := ""
			json.Unmarshal(keypairs[1], &serverName)

			results = append(results, &MacAddrRecord{
				ServerName: serverName,
				MacAddr:    macAddr,
			})
		}

		js, _ := json.Marshal(results)
		utils.SendJSONResponse(w, string(js))
	}
}

/*
	Zoraxy Host Info
*/

func HandleZoraxyInfo(w http.ResponseWriter, r *http.Request) {
	type ZoraxyInfo struct {
		Version           string
		NodeUUID          string
		Development       bool
		BootTime          int64
		EnableSshLoopback bool
		ZerotierConnected bool
	}

	displayUUID := nodeUUID
	displayAllowSSHLB := *allowSshLoopback
	displayBootTime := bootTime

	if !authAgent.CheckAuth(r) {
		displayUUID = "Unauthorized"
		displayAllowSSHLB = false
		displayBootTime = 0
	}

	info := ZoraxyInfo{
		Version:           SYSTEM_VERSION,
		NodeUUID:          displayUUID,
		Development:       *development_build,
		BootTime:          displayBootTime,
		EnableSshLoopback: displayAllowSSHLB,
	}

	js, _ := json.MarshalIndent(info, "", " ")
	utils.SendJSONResponse(w, string(js))
}

func HandleGeoIpLookup(w http.ResponseWriter, r *http.Request) {
	ip, err := utils.GetPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "ip not given")
		return
	}

	cc, err := geodbStore.ResolveCountryCodeFromIP(ip)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	js, _ := json.Marshal(cc)
	utils.SendJSONResponse(w, string(js))
}

// HandleIpAccessCheck resolves the GeoIP country code for the given IP and
// evaluates every access rule to report whether the IP would be permitted.
func HandleIpAccessCheck(w http.ResponseWriter, r *http.Request) {
	ip, err := utils.GetPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "ip not given")
		return
	}

	// Resolve country code
	cc, err := geodbStore.ResolveCountryCodeFromIP(ip)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Evaluate each access rule
	type RuleResult struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Allowed bool   `json:"allowed"`
	}

	type Result struct {
		CountryIsoCode string       `json:"countryIsoCode"`
		Rules          []RuleResult `json:"rules"`
	}

	allRules := accessController.ListAllAccessRules()
	ruleResults := make([]RuleResult, 0, len(allRules))
	for _, rule := range allRules {
		ruleResults = append(ruleResults, RuleResult{
			ID:      rule.ID,
			Name:    rule.Name,
			Allowed: rule.AllowIpAccess(ip),
		})
	}

	result := Result{
		CountryIsoCode: cc.CountryIsoCode,
		Rules:          ruleResults,
	}

	js, _ := json.Marshal(result)
	utils.SendJSONResponse(w, string(js))
}
