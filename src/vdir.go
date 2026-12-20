package main

/*
	Vdir.go

	This script handle virtual directory functions
	in global scopes

	Author: tobychui
*/

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
	"imuslab.com/zoraxy/mod/utils"
)

// Parse the block access options of a vdir from request, status code default to 403 if not given
func parseVdirBlockOptions(r *http.Request) (bool, int, error) {
	blockAccess, _ := utils.PostBool(r, "blockAccess")
	if !blockAccess {
		return false, 0, nil
	}

	rawStatusCode, err := utils.PostPara(r, "blockStatusCode")
	if err != nil {
		return true, http.StatusForbidden, nil
	}
	statusCode, err := strconv.Atoi(strings.TrimSpace(rawStatusCode))
	if err != nil || !errorpage.IsErrorStatusCode(statusCode) {
		return false, 0, errors.New("block status code must be between 400 and 599")
	}
	return true, statusCode, nil
}

// List the Virtual directory under given proxy rule
func ReverseProxyListVdir(w http.ResponseWriter, r *http.Request) {
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}

	var targetEndpoint *dynamicproxy.ProxyEndpoint
	switch eptype {
	case "host":
		endpoint, err := utils.PostPara(r, "ep")
		if err != nil {
			utils.SendErrorResponse(w, "endpoint not defined")
			return
		}

		targetEndpoint, err = dynamicProxyRouter.LoadProxy(endpoint)
		if err != nil {
			utils.SendErrorResponse(w, "target endpoint not found")
			return
		}
	case "root":
		targetEndpoint = dynamicProxyRouter.Root
	default:
		utils.SendErrorResponse(w, "invalid type given")
		return
	}

	// Parse result to json
	vdirs := targetEndpoint.VirtualDirectories
	if targetEndpoint.VirtualDirectories == nil {
		// Avoid returning null to front-end
		vdirs = []*dynamicproxy.VirtualDirectoryEndpoint{}
	}
	js, _ := json.Marshal(vdirs)
	utils.SendJSONResponse(w, string(js))
}

// Add Virtual Directory to a host
func ReverseProxyAddVdir(w http.ResponseWriter, r *http.Request) {
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}

	matchingPath, err := utils.PostPara(r, "path")
	if err != nil {
		utils.SendErrorResponse(w, "matching path not defined")
		return
	}

	// Must start with /
	if !strings.HasPrefix(matchingPath, "/") {
		matchingPath = "/" + matchingPath
	}

	blockAccess, blockStatusCode, err := parseVdirBlockOptions(r)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	domain, err := utils.PostPara(r, "domain")
	if err != nil && !blockAccess {
		utils.SendErrorResponse(w, "target domain not defined")
		return
	}

	// Assume false if not given
	reqTLS, _ := utils.PostBool(r, "reqTLS")
	skipValid, _ := utils.PostBool(r, "skipValid")

	if blockAccess {
		// Blocked vdir has no proxy target
		domain = ""
		reqTLS = false
		skipValid = false
	}

	// Load the target proxy endpoint from runtime
	var targetProxyEndpoint *dynamicproxy.ProxyEndpoint
	switch eptype {
	case "root":
		// Check if root is running at reverse proxy mode
		if dynamicProxyRouter.Root.DefaultSiteOption != dynamicproxy.DefaultSite_ReverseProxy {
			utils.SendErrorResponse(w, "virtual directory can only be added to root router under proxy mode")
			return
		}
		targetProxyEndpoint = dynamicProxyRouter.Root
	case "host":
		endpointID, err := utils.PostPara(r, "endpoint")
		if err != nil {
			utils.SendErrorResponse(w, "endpoint not defined")
			return
		}

		loadedEndpoint, err := dynamicProxyRouter.LoadProxy(endpointID)
		if err != nil {
			utils.SendErrorResponse(w, "selected proxy host not exists")
			return
		}

		targetProxyEndpoint = loadedEndpoint
	default:
		utils.SendErrorResponse(w, "invalid proxy type given")
		return
	}

	// Create a virtual directory entry base on the above info
	newVirtualDirectoryRouter := dynamicproxy.VirtualDirectoryEndpoint{
		MatchingPath:        matchingPath,
		Domain:              domain,
		RequireTLS:          reqTLS,
		SkipCertValidations: skipValid,
		BlockAccess:         blockAccess,
		BlockStatusCode:     blockStatusCode,
	}

	// Add Virtual Directory Rule to this Proxy Endpoint
	activatedProxyEndpoint, err := targetProxyEndpoint.AddVirtualDirectoryRule(&newVirtualDirectoryRouter)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Save it to file
	if err := SaveReverseProxyConfig(activatedProxyEndpoint); err != nil {
		SystemWideLogger.PrintAndLog("Config", "Fail to write vdir rules update to config file", err)
	}

	// Update uptime monitor
	UpdateUptimeMonitorTargets()
	utils.SendOK(w)
}

func ReverseProxyDeleteVdir(w http.ResponseWriter, r *http.Request) {
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}

	vdir, err := utils.PostPara(r, "vdir")
	if err != nil {
		utils.SendErrorResponse(w, "vdir matching key not defined")
		return
	}

	var targetEndpoint *dynamicproxy.ProxyEndpoint
	switch eptype {
	case "root":
		targetEndpoint = dynamicProxyRouter.Root
	case "host":
		// Proxy rule
		matchingPath, err := utils.PostPara(r, "path")
		if err != nil {
			utils.SendErrorResponse(w, "matching path not defined")
			return
		}

		ept, err := dynamicProxyRouter.LoadProxy(matchingPath)
		if err != nil {
			utils.SendErrorResponse(w, "target proxy rule not found")
			return
		}

		targetEndpoint = ept
	default:
		utils.SendErrorResponse(w, "invalid endpoint type")
		return
	}

	// Delete the Vdir from endpoint
	err = targetEndpoint.RemoveVirtualDirectoryRuleByMatchingPath(vdir)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	err = SaveReverseProxyConfig(targetEndpoint)
	if err != nil {
		SystemWideLogger.PrintAndLog("Config", "Fail to write vdir rules update to config file", err)
		utils.SendErrorResponse(w, "unable to write changes to file")
		return
	}

	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

// Handle update of reverse proxy vdir rules
func ReverseProxyEditVdir(w http.ResponseWriter, r *http.Request) {
	eptype, err := utils.PostPara(r, "type") // Support root and host
	if err != nil {
		utils.SendErrorResponse(w, "type not defined")
		return
	}

	vdir, err := utils.PostPara(r, "vdir")
	if err != nil {
		utils.SendErrorResponse(w, "vdir matching key not defined")
		return
	}

	blockAccess, blockStatusCode, err := parseVdirBlockOptions(r)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	domain, err := utils.PostPara(r, "domain")
	if err != nil && !blockAccess {
		utils.SendErrorResponse(w, "target domain not defined")
		return
	}

	// Assume false if not given
	reqTLS, _ := utils.PostBool(r, "reqTLS")
	skipValid, _ := utils.PostBool(r, "skipValid")

	if blockAccess {
		// Blocked vdir has no proxy target
		domain = ""
		reqTLS = false
		skipValid = false
	}

	var targetEndpoint *dynamicproxy.ProxyEndpoint
	switch eptype {
	case "root":
		targetEndpoint = dynamicProxyRouter.Root
	case "host":
		// Proxy rule
		matchingPath, err := utils.PostPara(r, "path")
		if err != nil {
			utils.SendErrorResponse(w, "matching path not defined")
			return
		}

		ept, err := dynamicProxyRouter.LoadProxy(matchingPath)
		if err != nil {
			utils.SendErrorResponse(w, "target proxy rule not found")
			return
		}

		targetEndpoint = ept
	default:
		utils.SendErrorResponse(w, "invalid endpoint type given")
		return
	}

	// Check if the target vdir exists
	if targetEndpoint.GetVirtualDirectoryRuleByMatchingPath(vdir) == nil {
		utils.SendErrorResponse(w, "target virtual directory rule not exists")
		return
	}

	// Overwrite the target endpoint
	newVdirRule := dynamicproxy.VirtualDirectoryEndpoint{
		MatchingPath:        vdir,
		Domain:              domain,
		RequireTLS:          reqTLS,
		SkipCertValidations: skipValid,
		Disabled:            false,
		BlockAccess:         blockAccess,
		BlockStatusCode:     blockStatusCode,
	}

	if err := targetEndpoint.RemoveVirtualDirectoryRuleByMatchingPath(vdir); err != nil {
		SystemWideLogger.PrintAndLog("Config", "Failed to remove virtual directory rule", err)
	}
	activatedProxyEndpoint, err := targetEndpoint.AddVirtualDirectoryRule(&newVdirRule)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Save changes to file
	if err := SaveReverseProxyConfig(activatedProxyEndpoint); err != nil {
		SystemWideLogger.PrintAndLog("Config", "Fail to write vdir rules update to config file", err)
	}

	UpdateUptimeMonitorTargets()

	utils.SendOK(w)
}

// ReverseProxyBulkApplyVdirByForwardAuth bulk-manages a virtual directory across hosts based on
// their Forward Auth state, so the auth callback directory (e.g. Authentik's
// /outpost.goauthentik.io) can be set up or torn down without per-host manual work.
//
//	action=add    -> create the directory on every host that USES Forward Auth
//	action=remove -> remove the directory from every host that does NOT use Forward Auth
//
// Existing directories are only skipped (add) or removed when their target matches the spec
// exactly; a directory at the same path with different settings is reported as a conflict and
// left untouched, so nothing is silently overwritten or deleted.
func ReverseProxyBulkApplyVdirByForwardAuth(w http.ResponseWriter, r *http.Request) {
	action, err := utils.PostPara(r, "action")
	if err != nil || (action != "add" && action != "remove") {
		utils.SendErrorResponse(w, "invalid action, expected 'add' or 'remove'")
		return
	}

	matchingPath, err := utils.PostPara(r, "path")
	if err != nil || strings.TrimSpace(matchingPath) == "" {
		utils.SendErrorResponse(w, "matching path not defined")
		return
	}
	if !strings.HasPrefix(matchingPath, "/") {
		matchingPath = "/" + matchingPath
	}

	domain, err := utils.PostPara(r, "domain")
	if err != nil || strings.TrimSpace(domain) == "" {
		utils.SendErrorResponse(w, "target domain not defined")
		return
	}

	reqTLS, _ := utils.PostBool(r, "reqTLS")
	skipValid, _ := utils.PostBool(r, "skipValid")

	ensurePresent := (action == "add")

	// Collect the target host endpoints first so we don't mutate the map while ranging it.
	// "add" applies to hosts using Forward Auth; "remove" applies to all other hosts.
	targets := []*dynamicproxy.ProxyEndpoint{}
	dynamicProxyRouter.ProxyEndpoints.Range(func(key, value interface{}) bool {
		ep, ok := value.(*dynamicproxy.ProxyEndpoint)
		if !ok {
			return true
		}
		usesForwardAuth := ep.AuthenticationProvider != nil &&
			ep.AuthenticationProvider.AuthMethod == dynamicproxy.AuthMethodForward
		if usesForwardAuth == ensurePresent {
			targets = append(targets, ep)
		}
		return true
	})

	created := []string{}
	removed := []string{}
	skipped := []string{}
	conflicts := []string{}
	failed := []string{}

	for _, ep := range targets {
		existing := ep.GetVirtualDirectoryRuleByMatchingPath(matchingPath)
		switch dynamicproxy.ClassifyBulkVdir(ensurePresent, existing, domain, reqTLS, skipValid) {
		case dynamicproxy.BulkVdirCreate:
			newVdir := dynamicproxy.VirtualDirectoryEndpoint{
				MatchingPath:        matchingPath,
				Domain:              domain,
				RequireTLS:          reqTLS,
				SkipCertValidations: skipValid,
			}
			activatedProxyEndpoint, addErr := ep.AddVirtualDirectoryRule(&newVdir)
			if addErr != nil {
				failed = append(failed, ep.RootOrMatchingDomain)
				continue
			}
			if err := SaveReverseProxyConfig(activatedProxyEndpoint); err != nil {
				SystemWideLogger.PrintAndLog("Config", "Fail to write vdir rules update to config file", err)
			}
			created = append(created, ep.RootOrMatchingDomain)
		case dynamicproxy.BulkVdirRemove:
			// Re-fetch right before deletion: if the vdir was edited concurrently and
			// no longer points at the SSO endpoint, treat it as a conflict instead.
			current := ep.GetVirtualDirectoryRuleByMatchingPath(matchingPath)
			if current == nil || !current.HasSameTarget(domain, reqTLS, skipValid) {
				conflicts = append(conflicts, ep.RootOrMatchingDomain)
				continue
			}
			if removeErr := ep.RemoveVirtualDirectoryRuleByMatchingPath(matchingPath); removeErr != nil {
				failed = append(failed, ep.RootOrMatchingDomain)
				continue
			}
			if err := SaveReverseProxyConfig(ep); err != nil {
				SystemWideLogger.PrintAndLog("Config", "Fail to write vdir rules update to config file", err)
			}
			removed = append(removed, ep.RootOrMatchingDomain)
		case dynamicproxy.BulkVdirSkip:
			skipped = append(skipped, ep.RootOrMatchingDomain)
		case dynamicproxy.BulkVdirConflict:
			conflicts = append(conflicts, ep.RootOrMatchingDomain)
		case dynamicproxy.BulkVdirNoop:
			// Nothing to do on this host
		}
	}

	if len(created) > 0 || len(removed) > 0 {
		UpdateUptimeMonitorTargets()
	}

	js, _ := json.Marshal(map[string]interface{}{
		"action":    action,
		"created":   created,
		"removed":   removed,
		"skipped":   skipped,
		"conflicts": conflicts,
		"failed":    failed,
	})
	utils.SendJSONResponse(w, string(js))
}
