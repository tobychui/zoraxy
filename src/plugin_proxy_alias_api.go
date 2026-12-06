package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

func domainPatternsOverlap(left, right string) bool {
	left, right = strings.ToLower(strings.TrimSpace(left)), strings.ToLower(strings.TrimSpace(right))
	matches := func(pattern, hostname string) bool {
		if !strings.HasPrefix(pattern, "*.") {
			return pattern == hostname
		}
		suffix := strings.TrimPrefix(pattern, "*.")
		return hostname != suffix && strings.HasSuffix(hostname, "."+suffix)
	}
	if matches(left, right) || matches(right, left) {
		return true
	}
	if strings.HasPrefix(left, "*.") && strings.HasPrefix(right, "*.") {
		leftSuffix, rightSuffix := strings.TrimPrefix(left, "*."), strings.TrimPrefix(right, "*.")
		return strings.HasSuffix(leftSuffix, "."+rightSuffix) || strings.HasSuffix(rightSuffix, "."+leftSuffix)
	}
	return false
}

func validateProxyAliases(router *dynamicproxy.Router, hostname string, aliases []string) error {
	hostname = strings.TrimSpace(hostname)
	if hostname == "" || hostname == "/" {
		return errors.New("invalid hostname")
	}
	seen := []string{hostname}
	for _, alias := range aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" || alias == "/" {
			return errors.New("alias cannot be empty or reserved")
		}
		for _, prior := range seen {
			if domainPatternsOverlap(prior, alias) {
				return errors.New("duplicate hostname or alias")
			}
		}
		seen = append(seen, alias)
	}

	var collision bool
	router.ProxyEndpoints.Range(func(_, value interface{}) bool {
		endpoint, ok := value.(*dynamicproxy.ProxyEndpoint)
		if !ok || endpoint == nil || strings.EqualFold(endpoint.RootOrMatchingDomain, hostname) {
			return true
		}
		for _, name := range seen {
			if domainPatternsOverlap(endpoint.RootOrMatchingDomain, name) {
				collision = true
				return false
			}
			for _, existingAlias := range endpoint.MatchingDomainAlias {
				if domainPatternsOverlap(existingAlias, name) {
					collision = true
					return false
				}
			}
		}
		return true
	})
	if collision {
		return errors.New("hostname or alias already belongs to another proxy")
	}
	return nil
}

// Alias replacement is idempotent; an empty array clears all aliases.
func pluginProxyDomainAliases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	hostname, err := utils.PostPara(r, "hostname")
	if err != nil {
		utils.SendErrorResponse(w, "hostname not defined")
		return
	}
	aliasesJSON, err := utils.PostPara(r, "aliases")
	if err != nil {
		utils.SendErrorResponse(w, "aliases not defined")
		return
	}
	var aliases []string
	if err := json.Unmarshal([]byte(aliasesJSON), &aliases); err != nil || aliases == nil {
		utils.SendErrorResponse(w, "invalid alias list")
		return
	}
	for i := range aliases {
		aliases[i] = strings.TrimSpace(aliases[i])
	}
	hostname = strings.TrimSpace(hostname)
	endpoint, err := dynamicProxyRouter.LoadProxy(hostname)
	if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
		utils.SendErrorResponse(w, "host proxy not found")
		return
	}
	if err := validateProxyAliases(dynamicProxyRouter, hostname, aliases); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	updated := dynamicproxy.CopyEndpoint(endpoint)
	updated.MatchingDomainAlias = aliases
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

// Header upsert is idempotent and replaces all matching keys case-insensitively.
