package main

import (
	"net/http"
	"strings"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/utils"
)

func proxyHostnameConflict(router *dynamicproxy.Router, hostname string) bool {
	conflict := false
	hostname = strings.TrimSpace(hostname)
	router.ProxyEndpoints.Range(func(_, value interface{}) bool {
		endpoint, ok := value.(*dynamicproxy.ProxyEndpoint)
		if !ok || endpoint == nil {
			return true
		}
		if strings.EqualFold(strings.TrimSpace(endpoint.RootOrMatchingDomain), hostname) {
			conflict = true
			return false
		}
		for _, alias := range endpoint.MatchingDomainAlias {
			if strings.EqualFold(strings.TrimSpace(alias), hostname) {
				conflict = true
				return false
			}
		}
		return true
	})
	return conflict
}

// Create is non-idempotent: an existing hostname is rejected.
func pluginProxyDomainCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	hostname, err := utils.PostPara(r, "hostname")
	if err != nil {
		utils.SendErrorResponse(w, "hostname not defined")
		return
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" || hostname == "/" {
		utils.SendErrorResponse(w, "invalid hostname")
		return
	}
	if proxyHostnameConflict(dynamicProxyRouter, hostname) {
		utils.SendErrorResponse(w, "hostname already belongs to a proxy")
		return
	}
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	endpoint.ProxyType = dynamicproxy.ProxyTypeHost
	endpoint.RootOrMatchingDomain = hostname
	endpoint.ActiveOrigins = []*loadbalance.Upstream{}
	endpoint.InactiveOrigins = []*loadbalance.Upstream{}
	endpoint.MatchingDomainAlias = []string{}
	prepared, err := dynamicProxyRouter.PrepareProxyRoute(&endpoint)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := SaveReverseProxyConfig(&endpoint); err != nil {
		utils.SendErrorResponse(w, "unable to save proxy configuration")
		return
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(prepared); err != nil {
		_ = RemoveReverseProxyConfig(hostname)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	UpdateUptimeMonitorTargets()
	utils.SendOK(w)
}

// Rename rejects missing domains and collisions; renaming to the current name is idempotent.

func pluginProxyDomainRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	oldHostname, err := utils.PostPara(r, "old_hostname")
	if err != nil {
		utils.SendErrorResponse(w, "old_hostname not defined")
		return
	}
	newHostname, err := utils.PostPara(r, "new_hostname")
	if err != nil {
		utils.SendErrorResponse(w, "new_hostname not defined")
		return
	}
	oldHostname, newHostname = strings.TrimSpace(oldHostname), strings.TrimSpace(newHostname)
	if oldHostname == "" || newHostname == "" || newHostname == "/" {
		utils.SendErrorResponse(w, "invalid hostname")
		return
	}
	endpoint, err := dynamicProxyRouter.LoadProxy(oldHostname)
	if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
		utils.SendErrorResponse(w, "host proxy not found")
		return
	}
	oldHostname = endpoint.RootOrMatchingDomain
	if oldHostname == newHostname {
		utils.SendOK(w)
		return
	}
	if !strings.EqualFold(oldHostname, newHostname) {
		if proxyHostnameConflict(dynamicProxyRouter, newHostname) {
			utils.SendErrorResponse(w, "hostname already belongs to a proxy")
			return
		}
	}
	updated := dynamicproxy.CopyEndpoint(endpoint)
	updated.RootOrMatchingDomain = newHostname
	prepared, err := dynamicProxyRouter.PrepareProxyRoute(updated)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := SaveReverseProxyConfig(updated); err != nil {
		utils.SendErrorResponse(w, "unable to save proxy configuration")
		return
	}
	if err := RemoveReverseProxyConfig(oldHostname); err != nil {
		_ = RemoveReverseProxyConfig(newHostname)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := dynamicProxyRouter.RemoveProxyEndpointByRootname(oldHostname); err != nil {
		_ = SaveReverseProxyConfig(endpoint)
		_ = RemoveReverseProxyConfig(newHostname)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(prepared); err != nil {
		_ = SaveReverseProxyConfig(endpoint)
		_ = dynamicProxyRouter.AddProxyRouteToRuntime(endpoint)
		_ = RemoveReverseProxyConfig(newHostname)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	UpdateUptimeMonitorTargets()
	utils.SendOK(w)
}

// Delete rejects a missing domain rather than treating it as an idempotent success.

func pluginProxyDomainDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	hostname, err := utils.PostPara(r, "hostname")
	if err != nil {
		utils.SendErrorResponse(w, "hostname not defined")
		return
	}
	hostname = strings.TrimSpace(hostname)
	endpoint, err := dynamicProxyRouter.LoadProxy(hostname)
	if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
		utils.SendErrorResponse(w, "host proxy not found")
		return
	}
	if err := RemoveReverseProxyConfig(endpoint.RootOrMatchingDomain); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := dynamicProxyRouter.RemoveProxyEndpointByRootname(hostname); err != nil {
		_ = SaveReverseProxyConfig(endpoint)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	UpdateUptimeMonitorTargets()
	utils.SendOK(w)
}

// Alias replacement is idempotent; an empty array clears all aliases.
