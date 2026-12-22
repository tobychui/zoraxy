package dynamicproxy

import (
	"net/http"

	"imuslab.com/zoraxy/mod/access"
	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
	"imuslab.com/zoraxy/mod/eventsystem"
	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin/events"
)

// Handle access check (blacklist / whitelist), return true if request is handled (aka blocked)
// if the return value is false, you can continue process the response writer
func (h *ProxyHandler) handleAccessRouting(ruleID string, w http.ResponseWriter, r *http.Request, sep *ProxyEndpoint) bool {
	accessRule, err := h.Parent.Option.AccessController.GetAccessRuleByID(ruleID)
	if err != nil {
		// Unable to load access rule. Target rule not found?
		h.Parent.Option.Logger.PrintAndLog("proxy-access", "Unable to load access rule: "+ruleID, err)
		w.WriteHeader(http.StatusInternalServerError)
		if _, err := w.Write([]byte("500 - Internal Server Error")); err != nil {
			h.Parent.Option.Logger.PrintAndLog("proxy-access", "Unable to write error response", err)
		}
		return true
	}

	isBlocked, blockedReason := accessRequestBlocked(accessRule, h.Parent.errorPages(), w, r)
	if isBlocked {
		h.Parent.logRequest(r, false, 403, blockedReason, r.Host, "", sep)
	}
	return isBlocked
}

// Return boolean, return true if access is blocked
// For string, it will return the blocked reason (if any)
func accessRequestBlocked(accessRule *access.AccessRule, errorPages *errorpage.Manager, w http.ResponseWriter, r *http.Request) (bool, string) {
	// Check if this ip is in blacklist
	clientIpAddr := accessRule.GetClientIP(r)
	if accessRule.IsBlacklisted(clientIpAddr) {
		errorPages.ServeErrorPage(w, errorpage.ActionBlacklist, http.StatusForbidden)

		// Emit blacklisted IP blocked event
		// Get the comment for this IP
		comment, err := accessRule.GetBlacklistedIPComment(clientIpAddr)
		if err != nil {
			comment = "blacklisted"
		}
		eventsystem.Publisher.Emit(
			&events.BlacklistedIPBlockedEvent{
				IP:           clientIpAddr,
				Comment:      comment,
				RequestedURL: r.URL.String(),
				Hostname:     r.Host,
				UserAgent:    r.Header.Get("User-Agent"),
				Method:       r.Method,
			},
		)

		return true, "blacklist"
	}

	// Check if this ip is in whitelist
	if !accessRule.IsWhitelisted(clientIpAddr) {
		errorPages.ServeErrorPage(w, errorpage.ActionWhitelist, http.StatusForbidden)
		return true, "whitelist"
	}

	// Not blocked.
	return false, ""
}

// GetClientIPForEndpoint resolves the real client IP of a request using the
// access rule bounded to the given proxy endpoint. Header supplied addresses
// (X-Real-IP, CF-Connecting-IP, Fastly-Client-IP, X-Forwarded-For) are only
// honored when the access rule opted in to trusting proxy headers
func (router *Router) GetClientIPForEndpoint(r *http.Request, pe *ProxyEndpoint) string {
	ruleID := "default"
	if pe != nil && pe.AccessFilterUUID != "" {
		ruleID = pe.AccessFilterUUID
	}

	if router.Option != nil && router.Option.AccessController != nil {
		accessRule, err := router.Option.AccessController.GetAccessRuleByID(ruleID)
		if err == nil {
			if clientIP := accessRule.GetClientIP(r); clientIP != "" {
				return clientIP
			}
		}
	}

	// Access rule not available. Fallback to the connection address only
	return netutils.GetRequesterIPUntrusted(r)
}
