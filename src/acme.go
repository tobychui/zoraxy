package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/acme"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	acme.go

	This script handle special routing required for acme auto cert renew functions
*/

// acmeTokenRegex validates ACME HTTP-01 challenge tokens (RFC 8555).
// Token format: base64url encoded, characters [A-Za-z0-9_-].
var acmeTokenRegex = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Helper function to generate a random port above a specified value
func getRandomPort(minPort int) int {
	return rand.Intn(65535-minPort) + minPort
}

// init the new ACME instance
func initACME() *acme.ACMEHandler {
	SystemWideLogger.Println("Starting ACME handler")
	// Generate a random port above 30000
	port := getRandomPort(30000)

	// Check if the port is already in use
	for acme.IsPortInUse(port) {
		port = getRandomPort(30000)
	}

	keyFileMode := parseACMEFileMode(*acmeKeyFileMode, 0o600, "acmekeymode")
	publicFileMode := parseACMEFileMode(*acmePublicFileMode, 0o644, "acmepublicmode")

	handler := acme.NewACME(strconv.Itoa(port), sysdb, SystemWideLogger, *acmeTestMode, keyFileMode, publicFileMode)
	handler.HTTP01Prepare = http01Prepare
	return handler
}

// http01Prepare makes the reverse proxy ready for HTTP-01 challenges.
// Temporarily enables the port 80 listener and HTTP-to-HTTPS redirect when needed.
// The returned function restores only the settings that were changed.
func http01Prepare() (func(), error) {
	if dynamicProxyRouter == nil {
		return nil, errors.New("reverse proxy is not initialized")
	}
	if !dynamicProxyRouter.Running {
		return nil, errors.New("reverse proxy is not running")
	}
	if _, err := dynamicProxyRouter.GetRoutingRuleById("acme-autorenew"); err != nil {
		return nil, errors.New("ACME routing rule is not registered")
	}

	switch dynamicProxyRouter.Option.Port {
	case 80:
		return nil, nil
	case 443:
		if !dynamicProxyRouter.Option.UseTls {
			return nil, errors.New("HTTP-01 requires TLS mode when listening on port 443")
		}

		restorePort80 := false
		restoreRedirect := false

		if !dynamicProxyRouter.Option.ListenOnPort80 {
			dynamicProxyRouter.UpdatePort80ListenerState(true)
			restorePort80 = true
		}
		if !dynamicProxyRouter.Option.ForceHttpsRedirect {
			dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(true)
			restoreRedirect = true
		}

		if restorePort80 || restoreRedirect {
			// Add a 2 second delay to make sure everything is settle down
			time.Sleep(2 * time.Second)
		}

		// Restart is synchronous; if port 80 is already taken the listener is
		// not started and the state check below fails.
		if !dynamicProxyRouter.GetPort80ListenerState() {
			if restoreRedirect && dynamicProxyRouter.Option.ForceHttpsRedirect {
				dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(false)
			}
			if restorePort80 && dynamicProxyRouter.Option.ListenOnPort80 {
				dynamicProxyRouter.UpdatePort80ListenerState(false)
			}
			return nil, errors.New("port 80 listener could not be started")
		}

		return func() {
			if restoreRedirect && dynamicProxyRouter.Option.ForceHttpsRedirect {
				dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(false)
			}
			if restorePort80 && dynamicProxyRouter.Option.ListenOnPort80 {
				dynamicProxyRouter.UpdatePort80ListenerState(false)
			}
		}, nil
	default:
		return nil, fmt.Errorf("ACME HTTP-01 requires the proxy to listen on port 80 or 443 (current: %d)", dynamicProxyRouter.Option.Port)
	}
}

func parseACMEFileMode(raw string, fallback os.FileMode, flagName string) os.FileMode {
	parsed, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		SystemWideLogger.Println("Invalid " + flagName + " value " + raw + ", using fallback " + fmt.Sprintf("%#o", fallback))
		return fallback
	}

	return os.FileMode(parsed)
}

// // Restart ACME handler and auto renewer
// func restartACMEHandler() {
// 	SystemWideLogger.Println("Restarting ACME handler")
// 	// Close the current handler and auto renewer
// 	acmeHandler.Close()
// 	acmeAutoRenewer.Close()
// 	acmeDeregisterSpecialRoutingRule()
//
// 	// Reinit the handler with a new random port
// 	acmeHandler = initACME()
//
// 	acmeRegisterSpecialRoutingRule()
// }

// create the special routing rule for ACME
func acmeRegisterSpecialRoutingRule() {
	SystemWideLogger.Println("Assigned temporary port:" + acmeHandler.Getport())

	err := dynamicProxyRouter.AddRoutingRules(&dynamicproxy.RoutingRule{
		ID: "acme-autorenew",
		MatchRule: func(r *http.Request) bool {
			// Use ParseRequestURI for strict RFC 3986 validation.
			parsedURL, err := url.ParseRequestURI(r.RequestURI)
			if err != nil {
				return false
			}
			return strings.HasPrefix(parsedURL.Path, "/.well-known/acme-challenge/")
		},
		RoutingHandler: func(w http.ResponseWriter, r *http.Request) {
			parsedURL, err := url.ParseRequestURI(r.RequestURI)
			if err != nil {
				http.Error(w, "Invalid request URI", http.StatusBadRequest)
				return
			}

			// HTTP-01 challenges (RFC 8555) use only the path, no query string.
			// Reject requests with query parameters as they are unexpected.
			if parsedURL.RawQuery != "" {
				http.Error(w, "Query string not allowed in ACME challenge", http.StatusBadRequest)
				return
			}

			// Whitelist: RFC 8555 token is base64url encoded [A-Za-z0-9_-].
			// Extract and validate the token part after the fixed prefix.
			prefix := "/.well-known/acme-challenge/"
			token := strings.TrimPrefix(parsedURL.Path, prefix)
			if len(token) == 0 || len(token) > 255 || !acmeTokenRegex.MatchString(token) {
				http.Error(w, "Invalid ACME challenge token", http.StatusBadRequest)
				return
			}

			// Build internal URL using only the validated path component,
			// preventing SSRF via userinfo injection in the raw URI.
			internalURL := "http://localhost:" + acmeHandler.Getport() + parsedURL.Path

			req, err := http.NewRequest(http.MethodGet, internalURL, nil)
			if err != nil {
				fmt.Printf("client: could not create request: %s\n", err)
				return
			}
			req.Host = r.Host

			res, err := http.DefaultClient.Do(req)
			if err != nil {
				fmt.Printf("client: error making http request: %s\n", err)
				return
			}
			defer func() {
				if err := res.Body.Close(); err != nil {
					SystemWideLogger.PrintAndLog("ACME", "Failed to close response body", err)
				}
			}()

			resBody, err := io.ReadAll(res.Body)
			if err != nil {
				fmt.Printf("error reading: %s\n", err)
				return
			}
			if _, err := w.Write(resBody); err != nil {
				SystemWideLogger.PrintAndLog("ACME", "Failed to write ACME response", err)
			}
		},
		Enabled:                true,
		UseSystemAccessControl: false,
	})
	if err != nil {
		SystemWideLogger.PrintAndLog("ACME", "Unable register temp port for DNS resolver", err)
	}
}

// // remove the special routing rule for ACME
// func acmeDeregisterSpecialRoutingRule() {
// 	SystemWideLogger.Println("Removing ACME routing rule")
// 	dynamicProxyRouter.RemoveRoutingRule("acme-autorenew")
// }

// Handle a manual certificate obtain/renew request from the web UI.
func AcmeCheckAndHandleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	// Pass over to the acmeHandler to deal with the communication
	acmeHandler.HandleRenewCertificate(w, r)

	// Update the TLS cert store buffer
	if err := tlsCertManager.UpdateLoadedCertList(); err != nil {
		SystemWideLogger.PrintAndLog("ACME", "Failed to update loaded certificate list", err)
	}
}

// HandleACMEPreferredCA return the user preferred / default CA for new subdomain auto creation
func HandleACMEPreferredCA(w http.ResponseWriter, r *http.Request) {
	type PreferredCA struct {
		Name    string `json:"name"`
		URL     string `json:"url"`
		SkipTLS bool   `json:"skipTLS"`
	}

	ca, err := utils.PostPara(r, "set")
	if err != nil {
		// Return the current ca to user
		prefCA := "Let's Encrypt"
		prefCAURL := ""
		skipTLS := false
		if err := sysdb.Read("acmepref", "prefca", &prefCA); err != nil {
			SystemWideLogger.PrintAndLog("ACME", "Failed to read ACME preference", err)
		}
		if err := sysdb.Read("acmepref", "prefcaurl", &prefCAURL); err != nil {
			SystemWideLogger.PrintAndLog("ACME", "Failed to read ACME preference", err)
		}
		if err := sysdb.Read("acmepref", "skipTLS", &skipTLS); err != nil {
			SystemWideLogger.PrintAndLog("ACME", "Failed to read ACME preference", err)
		}
		js, _ := json.Marshal(PreferredCA{
			Name:    prefCA,
			URL:     prefCAURL,
			SkipTLS: skipTLS,
		})
		utils.SendJSONResponse(w, string(js))
	} else {
		// Check if the CA is supported
		isSupported := acme.IsSupportedCA(ca, *acmeTestMode)

		if !isSupported && ca != "custom" {
			utils.SendErrorResponse(w, "The specified ACME CA is not supported")
			return
		}

		if ca == "custom" {
			customCAURL, err := utils.PostPara(r, "customURL")
			customCAURL = strings.TrimSpace(customCAURL)
			parsedURL, err2 := url.Parse(customCAURL)
			skipTLS, _ := utils.PostBool(r, "skipTLS")

			if err != nil || err2 != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
				utils.SendErrorResponse(w, "Invalid custom CA URL provided")
				return
			}
			if err := sysdb.Write("acmepref", "prefcaurl", customCAURL); err != nil {
				SystemWideLogger.PrintAndLog("ACME", "Failed to write ACME preference", err)
			}
			SystemWideLogger.Println("Updating prefered ACME CA URL to " + customCAURL)
			if err := sysdb.Write("acmepref", "skipTLS", skipTLS); err != nil {
				SystemWideLogger.PrintAndLog("ACME", "Failed to write ACME preference", err)
			}
			SystemWideLogger.Println("Updating prefered skipTLS to " + fmt.Sprintf("%t", skipTLS))
		}
		// Set the new config
		if err := sysdb.Write("acmepref", "prefca", ca); err != nil {
			SystemWideLogger.PrintAndLog("ACME", "Failed to write ACME preference", err)
		}
		SystemWideLogger.Println("Updating prefered ACME CA to " + ca)
		utils.SendOK(w)
	}
}
