package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	Reload proxy rules from disk

	A deployment that only changes files in the proxy rule folder (conf/proxy/*.config)
	should not have to restart Zoraxy, which drops every site it fronts for several
	seconds. This reads the rule files again and brings the running router in line
	with them, the same way the web UI changes a rule at runtime: prepare the new
	routing handler, then swap it into the running router.

	What it covers: the host rules and root.config in the proxy rule folder, and the
	list of loaded certificates.
	What it does not: the access rules, redirects, stream proxy rules, plugin groups
	and the other settings files, and the binary itself. A change to any of those
	still needs a restart.

	Triggers: POST /api/proxy/reload (management session) and SIGHUP to the process.
*/

// proxyRulesLoaded is true once start up has read the rule folder. A reload before
// that would race the start up load.
var proxyRulesLoaded atomic.Bool

var proxyReloadLock sync.Mutex

type ProxyReloadFailure struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

type ProxyReloadReport struct {
	Loaded      []string             `json:"loaded"`    //Rules that were not running and are now
	Changed     []string             `json:"changed"`   //Running rules replaced because their file differs
	Removed     []string             `json:"removed"`   //Running rules whose file is gone
	Unchanged   int                  `json:"unchanged"` //Running rules left as they were
	RootChanged bool                 `json:"rootChanged"`
	Failed      []ProxyReloadFailure `json:"failed"`
}

func (r *ProxyReloadReport) Summary() string {
	return fmt.Sprintf("reload from disk: loaded=%d changed=%d removed=%d unchanged=%d root_changed=%t failed=%d",
		len(r.Loaded), len(r.Changed), len(r.Removed), r.Unchanged, r.RootChanged, len(r.Failed))
}

func endpointJSON(ep *dynamicproxy.ProxyEndpoint) []byte {
	js, _ := json.Marshal(ep)
	return js
}

// ReloadProxyRulesFromDisk brings the running router in line with conf/proxy.
// A rule whose file cannot be read or prepared keeps running as it was and is
// listed under Failed; when anything failed no running rule is removed, because a
// file that cannot be read cannot say which rule it stands for.
func ReloadProxyRulesFromDisk() (*ProxyReloadReport, error) {
	proxyReloadLock.Lock()
	defer proxyReloadLock.Unlock()

	if dynamicProxyRouter == nil || !proxyRulesLoaded.Load() {
		return nil, errors.New("the proxy rules are still loading, try again in a moment")
	}

	report := &ProxyReloadReport{
		Loaded:  []string{},
		Changed: []string{},
		Removed: []string{},
		Failed:  []ProxyReloadFailure{},
	}

	confs, err := filepath.Glob(CONF_HTTP_PROXY + "/*.config")
	if err != nil {
		return nil, err
	}
	sort.Strings(confs)

	//Read every file first, so nothing is touched when none can be used
	desired := map[string]dynamicproxy.ProxyEndpoint{}
	desiredOrder := []string{}
	var desiredRoot *dynamicproxy.ProxyEndpoint
	for _, conf := range confs {
		endpoint, err := ParseReverseProxyConfig(conf)
		if err != nil {
			report.Failed = append(report.Failed, ProxyReloadFailure{File: filepath.Base(conf), Error: err.Error()})
			continue
		}
		switch endpoint.ProxyType {
		case dynamicproxy.ProxyTypeRoot:
			e := endpoint
			desiredRoot = &e
		case dynamicproxy.ProxyTypeHost:
			key := strings.ToLower(endpoint.RootOrMatchingDomain)
			if _, seen := desired[key]; !seen {
				desiredOrder = append(desiredOrder, key)
			}
			desired[key] = endpoint
		default:
			report.Failed = append(report.Failed, ProxyReloadFailure{File: filepath.Base(conf), Error: "not supported proxy type"})
		}
	}

	running := dynamicProxyRouter.GetProxyEndpointsAsMap()
	if len(desired) == 0 && len(running) > 0 {
		//An empty or missing rule folder is not a request to remove every rule
		return report, errors.New("no usable host rule in " + CONF_HTTP_PROXY + ", nothing was changed")
	}

	portsBefore := listeningPortKeys()

	//Add and replace
	for _, key := range desiredOrder {
		endpoint := desired[key]
		current, isRunning := running[key]
		if isRunning && bytes.Equal(endpointJSON(current), endpointJSON(&endpoint)) {
			report.Unchanged++
			continue
		}

		ready, err := dynamicProxyRouter.PrepareProxyRoute(&endpoint)
		if err == nil {
			//Store replaces the running rule of the same name in one step: no moment without a rule
			err = dynamicProxyRouter.AddProxyRouteToRuntime(ready)
		}
		if err != nil {
			report.Failed = append(report.Failed, ProxyReloadFailure{File: key + ".config", Error: err.Error()})
			continue
		}
		if isRunning {
			report.Changed = append(report.Changed, key)
		} else {
			report.Loaded = append(report.Loaded, key)
		}
	}

	//Root rule
	if desiredRoot != nil {
		if dynamicProxyRouter.Root != nil && bytes.Equal(endpointJSON(dynamicProxyRouter.Root), endpointJSON(desiredRoot)) {
			report.Unchanged++
		} else {
			ready, err := dynamicProxyRouter.PrepareProxyRoute(desiredRoot)
			if err == nil {
				err = dynamicProxyRouter.SetProxyRouteAsRoot(ready)
			}
			if err != nil {
				report.Failed = append(report.Failed, ProxyReloadFailure{File: "root.config", Error: err.Error()})
			} else {
				report.RootChanged = true
			}
		}
	}

	//Remove the rules whose file is gone
	if len(report.Failed) == 0 {
		removeKeys := []string{}
		for key := range running {
			if _, stillWanted := desired[key]; !stillWanted {
				removeKeys = append(removeKeys, key)
			}
		}
		sort.Strings(removeKeys)
		for _, key := range removeKeys {
			if err := running[key].Remove(); err != nil {
				report.Failed = append(report.Failed, ProxyReloadFailure{File: key + ".config", Error: err.Error()})
				continue
			}
			report.Removed = append(report.Removed, key)
		}
	}

	//Certificates: a restart reads the certificate folder again, so a reload does too. A name
	//that has its own <name>.pem is read from disk at the handshake; the list of loaded
	//certificates (wildcards, SNI matching) is only refreshed here.
	if tlsCertManager != nil {
		if err := tlsCertManager.UpdateLoadedCertList(); err != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "reload from disk: certificate list not refreshed", err)
		}
	}

	if len(report.Loaded)+len(report.Changed)+len(report.Removed) > 0 || report.RootChanged {
		if loadBalancer != nil {
			loadBalancer.ResetSessions()
		}
		if !equalStringSets(portsBefore, listeningPortKeys()) {
			dynamicProxyRouter.UpdateSecondaryListeners()
		}
		UpdateUptimeMonitorTargets()
	}

	if len(report.Failed) > 0 {
		return report, errors.New(fmt.Sprint(len(report.Failed)) + " rule file(s) could not be loaded and keep running as before")
	}
	return report, nil
}

func listeningPortKeys() []string {
	keys := []string{}
	for addr := range dynamicProxyRouter.GetCommonListeningPorts() {
		keys = append(keys, addr)
	}
	sort.Strings(keys)
	return keys
}

func equalStringSets(a []string, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// reloadLog writes one line to the system log. SIGHUP is handled from the first
// moment of start up, which can be before the logger exists, so STDOUT is the fallback.
func reloadLog(message string, err error) {
	if SystemWideLogger == nil {
		if err != nil {
			message += ": " + err.Error()
		}
		fmt.Println(message)
		return
	}
	SystemWideLogger.Log("proxy-config", message, err, true)
}

// runProxyReload reloads and writes one summary line to the system log,
// which is what a caller without a response body (SIGHUP) reads.
func runProxyReload(trigger string) (*ProxyReloadReport, error) {
	report, err := ReloadProxyRulesFromDisk()
	if report == nil {
		reloadLog("reload from disk ("+trigger+") refused", err)
		return report, err
	}
	reloadLog(report.Summary()+" ("+trigger+")", err)
	for _, f := range report.Failed {
		reloadLog("reload from disk: "+f.File+" not loaded", errors.New(f.Error))
	}
	return report, err
}

// ReverseProxyHandleReload is POST /api/proxy/reload
func ReverseProxyHandleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	report, err := runProxyReload("api")
	if report == nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	js, _ := json.Marshal(report)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		out, _ := json.Marshal(map[string]interface{}{"error": err.Error(), "report": report})
		w.Write(out)
		return
	}
	utils.SendJSONResponse(w, string(js))
}
