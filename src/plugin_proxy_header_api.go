package main

import (
	"net/http"
	"strings"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/rewrite"
	"imuslab.com/zoraxy/mod/utils"
)

func pluginProxyHeaderUpsert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	hostname, err := utils.PostPara(r, "hostname")
	if err != nil {
		utils.SendErrorResponse(w, "hostname not defined")
		return
	}
	direction, err := utils.PostPara(r, "direction")
	if err != nil {
		utils.SendErrorResponse(w, "direction not defined")
		return
	}
	name, err := utils.PostPara(r, "name")
	if err != nil {
		utils.SendErrorResponse(w, "name not defined")
		return
	}
	kind, err := utils.PostPara(r, "kind")
	if err != nil || (kind != "add" && kind != "remove") {
		utils.SendErrorResponse(w, "kind must be add or remove")
		return
	}
	value, _ := utils.PostPara(r, "value")
	if kind == "add" && value == "" {
		utils.SendErrorResponse(w, "value not defined")
		return
	}
	var rewriteDirection rewrite.HeaderDirection
	switch direction {
	case "toOrigin":
		rewriteDirection = rewrite.HeaderDirection_ZoraxyToUpstream
	case "toClient":
		rewriteDirection = rewrite.HeaderDirection_ZoraxyToDownstream
	default:
		utils.SendErrorResponse(w, "unsupported direction")
		return
	}
	hostname = strings.TrimSpace(hostname)
	endpoint, err := dynamicProxyRouter.LoadProxy(hostname)
	if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
		utils.SendErrorResponse(w, "host proxy not found")
		return
	}
	updated := dynamicproxy.CopyEndpoint(endpoint)
	if err := updated.AddUserDefinedHeader(&rewrite.UserDefinedHeader{
		Key: name, Value: value, Direction: rewriteDirection, IsRemove: kind == "remove",
	}); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	prepared, err := dynamicProxyRouter.PrepareProxyRoute(updated)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := SaveReverseProxyConfig(updated); err != nil {
		utils.SendErrorResponse(w, "unable to save proxy configuration")
		return
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(prepared); err != nil {
		_ = SaveReverseProxyConfig(endpoint)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	utils.SendOK(w)
}

// Header removal is idempotent and removes all matching keys case-insensitively.

func pluginProxyHeaderRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	hostname, err := utils.PostPara(r, "hostname")
	if err != nil {
		utils.SendErrorResponse(w, "hostname not defined")
		return
	}
	name, err := utils.PostPara(r, "name")
	if err != nil {
		utils.SendErrorResponse(w, "name not defined")
		return
	}
	endpoint, err := dynamicProxyRouter.LoadProxy(strings.TrimSpace(hostname))
	if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
		utils.SendErrorResponse(w, "host proxy not found")
		return
	}
	updated := dynamicproxy.CopyEndpoint(endpoint)
	if err := updated.RemoveUserDefinedHeader(name); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if err := SaveReverseProxyConfig(updated); err != nil {
		utils.SendErrorResponse(w, "unable to save proxy configuration")
		return
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(updated); err != nil {
		_ = SaveReverseProxyConfig(endpoint)
		utils.SendErrorResponse(w, err.Error())
		return
	}
	utils.SendOK(w)
}
