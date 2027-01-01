package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

// Handle front-end toggling TLS mode
func handleToggleTLSProxy(w http.ResponseWriter, r *http.Request) {
	currentTlsSetting := true // Default to true
	if dynamicProxyRouter.Option != nil {
		currentTlsSetting = dynamicProxyRouter.Option.UseTls
	}
	if sysdb.KeyExists("settings", "usetls") {
		if err := sysdb.Read("settings", "usetls", &currentTlsSetting); err != nil {
			SystemWideLogger.PrintAndLog("TLS", "Failed to read TLS setting", err)
		}
	}

	switch r.Method {
	case http.MethodGet:
		// Get the current status
		js, _ := json.Marshal(currentTlsSetting)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		newState, err := utils.PostBool(r, "set")
		if err != nil {
			utils.SendErrorResponse(w, "new state not set or invalid")
			return
		}
		if newState {
			if err := sysdb.Write("settings", "usetls", true); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to write TLS setting", err)
			}
			SystemWideLogger.Println("Enabling TLS mode on reverse proxy")
			dynamicProxyRouter.UpdateTLSSetting(true)
		} else {
			if err := sysdb.Write("settings", "usetls", false); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to write TLS setting", err)
			}
			SystemWideLogger.Println("Disabling TLS mode on reverse proxy")
			dynamicProxyRouter.UpdateTLSSetting(false)
		}
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

func minTlsVersionStringToUint16(version string) uint16 {
	// Update the setting
	var tlsVersionUint16 uint16
	switch version {
	case "1.0":
		tlsVersionUint16 = 0x0301
	case "1.1":
		tlsVersionUint16 = 0x0302
	case "1.2":
		tlsVersionUint16 = 0x0303
	case "1.3":
		tlsVersionUint16 = 0x0304
	}
	return tlsVersionUint16
}

// Handle the GET and SET of reverse proxy minimum TLS version
func handleSetTlsMinVersion(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		minTLSVersion := "1.2" // Default to 1.2
		if sysdb.KeyExists("settings", "minTLSVersion") {
			if err := sysdb.Read("settings", "minTLSVersion", &minTLSVersion); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to read TLS setting", err)
			}
		}
		js, _ := json.Marshal(minTLSVersion)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		newVersion, err := utils.PostPara(r, "set")
		if err != nil {
			utils.SendErrorResponse(w, "invalid TLS version")
			return
		}

		// Validate input
		allowed := map[string]bool{"1.0": true, "1.1": true, "1.2": true, "1.3": true}
		if !allowed[newVersion] {
			utils.SendErrorResponse(w, "invalid TLS version")
			return
		}

		// Do not allow lowering the minimum version below the requirement of the active TLS cipher profile
		newVersionUint16 := minTlsVersionStringToUint16(newVersion)
		if dynamicProxyRouter.Option != nil && newVersionUint16 < dynamicproxy.MinTLSVersionForProfile(dynamicProxyRouter.Option.TlsCipherProfile) {
			utils.SendErrorResponse(w, "cannot lower minimum TLS version below the requirement of the active TLS cipher profile")
			return
		}

		// Remember the previous setting for rollback
		oldVersion := "1.2"
		if sysdb.KeyExists("settings", "minTLSVersion") {
			if err := sysdb.Read("settings", "minTLSVersion", &oldVersion); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to read TLS setting", err)
			}
		}

		if err := sysdb.Write("settings", "minTLSVersion", newVersion); err != nil {
			SystemWideLogger.PrintAndLog("TLS", "Failed to write TLS setting", err)
		}
		// Update the setting
		SystemWideLogger.PrintAndLog("TLS", "Updating minimum TLS version to v"+newVersion+" or above", nil)
		if err := dynamicProxyRouter.SetTlsMinVersion(newVersionUint16); err != nil {
			// Rollback: restore the previous minimum version in DB and runtime and try to
			// revive the listener, as a failed restart may have left it stopped
			if err := sysdb.Write("settings", "minTLSVersion", oldVersion); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to write TLS setting", err)
			}
			if dynamicProxyRouter.Option != nil {
				dynamicProxyRouter.Option.MinTLSVersion = minTlsVersionStringToUint16(oldVersion)
			}
			if err := dynamicProxyRouter.Restart(); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to restore proxy listener after rollback", err)
			}
			utils.SendErrorResponse(w, "failed to apply minimum TLS version: "+err.Error())
			return
		}
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

// Handle the GET and SET of the reverse proxy TLS cipher profile
func handleSetTlsCipherProfile(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tlsCipherProfile := dynamicproxy.TlsCipherProfileDefault // Default to default
		if sysdb.KeyExists("settings", "tlsCipherProfile") {
			if err := sysdb.Read("settings", "tlsCipherProfile", &tlsCipherProfile); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to read TLS setting", err)
			}
		}
		js, _ := json.Marshal(tlsCipherProfile)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		newProfileRaw, err := utils.PostPara(r, "set")
		if err != nil {
			utils.SendErrorResponse(w, "invalid TLS cipher profile")
			return
		}

		// Validate input: casting an unknown string yields an invalid profile
		newProfile := dynamicproxy.TlsCipherProfile(newProfileRaw)
		if !newProfile.IsValid() {
			utils.SendErrorResponse(w, "invalid TLS cipher profile")
			return
		}

		// Do not allow selecting a cipher profile that requires a higher minimum TLS version than currently set
		if dynamicProxyRouter.Option != nil && dynamicProxyRouter.Option.MinTLSVersion < dynamicproxy.MinTLSVersionForProfile(newProfile) {
			utils.SendErrorResponse(w, "minimum TLS version too low for this cipher profile; raise the minimum TLS version first")
			return
		}

		// Remember the previous setting for rollback
		oldProfile := dynamicproxy.TlsCipherProfileDefault
		if dynamicProxyRouter.Option != nil {
			oldProfile = dynamicProxyRouter.Option.TlsCipherProfile
		}

		if err := sysdb.Write("settings", "tlsCipherProfile", newProfile); err != nil {
			SystemWideLogger.PrintAndLog("TLS", "Failed to write TLS setting", err)
		}
		// Update the setting
		SystemWideLogger.PrintAndLog("TLS", "Updating TLS cipher profile to "+string(newProfile), nil)
		if err := dynamicProxyRouter.SetTlsCipherProfile(newProfile); err != nil {
			// Rollback: restore the previous profile in DB and runtime and try to
			// revive the listener, as a failed restart may have left it stopped
			if err := sysdb.Write("settings", "tlsCipherProfile", oldProfile); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to write TLS setting", err)
			}
			if dynamicProxyRouter.Option != nil {
				dynamicProxyRouter.Option.TlsCipherProfile = oldProfile
			}
			if err := dynamicProxyRouter.Restart(); err != nil {
				SystemWideLogger.PrintAndLog("TLS", "Failed to restore proxy listener after rollback", err)
			}
			utils.SendErrorResponse(w, "failed to apply TLS cipher profile: "+err.Error())
			return
		}
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

func handleCertTryResolve(w http.ResponseWriter, r *http.Request) {
	// get the domain
	domain, err := utils.GetPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "invalid domain given")
		return
	}

	// get the proxy rule, the pass in domain value must be root or matching domain
	proxyRule, err := dynamicProxyRouter.GetProxyEndpointById(domain, false)
	if err != nil {
		// Try to resolve the domain via alias
		proxyRule, err = dynamicProxyRouter.GetProxyEndpointByAlias(domain)
		if err != nil {
			// No matching rule found
			utils.SendErrorResponse(w, "proxy rule not found for domain: "+domain)
			return
		}
	}

	// list all the alias domains for this rule
	allDomains := []string{proxyRule.RootOrMatchingDomain}
	aliasDomains := []string{}
	for _, alias := range proxyRule.MatchingDomainAlias {
		if alias != "" {
			aliasDomains = append(aliasDomains, alias)
			allDomains = append(allDomains, alias)
		}
	}

	// Try to resolve the domain
	domainKeyPairs := map[string]string{}
	for _, thisDomain := range allDomains {
		pubkey, prikey, err := tlsCertManager.GetCertificateByHostname(thisDomain)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		// Make sure pubkey and private key are not empty
		if pubkey == "" || prikey == "" {
			domainKeyPairs[thisDomain] = ""
		} else {
			// Store the key pair
			keyname := strings.TrimSuffix(filepath.Base(pubkey), filepath.Ext(pubkey))
			if keyname == "localhost" {
				// Internal certs like localhost should not be used
				// report as "fallback" key
				keyname = "fallback certificate"
			}
			domainKeyPairs[thisDomain] = keyname
		}

	}

	// A domain must be UseDNSValidation if it is a wildcard domain or its alias is a wildcard domain
	useDNSValidation := strings.HasPrefix(proxyRule.RootOrMatchingDomain, "*")
	for _, alias := range aliasDomains {
		if strings.HasPrefix(alias, "*") || strings.HasPrefix(domain, "*") {
			useDNSValidation = true
		}
	}

	type CertInfo struct {
		Domain           string            `json:"domain"`
		AliasDomains     []string          `json:"alias_domains"`
		DomainKeyPair    map[string]string `json:"domain_key_pair"`
		UseDNSValidation bool              `json:"use_dns_validation"`
	}

	result := &CertInfo{
		Domain:           proxyRule.RootOrMatchingDomain,
		AliasDomains:     aliasDomains,
		DomainKeyPair:    domainKeyPairs,
		UseDNSValidation: useDNSValidation,
	}

	js, _ := json.Marshal(result)
	utils.SendJSONResponse(w, string(js))
}

func handleSetDomainPreferredCertificate(w http.ResponseWriter, r *http.Request) {
	// Get the domain
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "invalid domain given")
		return
	}

	// Get the certificate name
	certName, err := utils.PostPara(r, "certname")
	if err != nil {
		utils.SendErrorResponse(w, "invalid certificate name given")
		return
	}

	// Load the target endpoint
	ept, err := dynamicProxyRouter.GetProxyEndpointById(domain, true)
	if err != nil {
		utils.SendErrorResponse(w, "proxy rule not found for domain: "+domain)
		return
	}

	// Set the preferred certificate for the domain
	err = dynamicProxyRouter.SetPreferredCertificateForDomain(ept, domain, certName)
	if err != nil {
		utils.SendErrorResponse(w, "failed to set preferred certificate: "+err.Error())
		return
	}

	err = SaveReverseProxyConfig(ept)
	if err != nil {
		utils.SendErrorResponse(w, "failed to save reverse proxy config: "+err.Error())
		return
	}

	utils.SendOK(w)
}
