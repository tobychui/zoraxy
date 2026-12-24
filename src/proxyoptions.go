package main

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/dynamicproxy/permissionpolicy"
	"imuslab.com/zoraxy/mod/mtls"
	"imuslab.com/zoraxy/mod/tlscert"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	proxyoptions.go

	Parsers for the structured settings of a proxy rule. They let /api/proxy/add
	create a rule with all of its settings in one request, so the rule is never
	live without its access control, and are shared with the APIs that edit the
	same settings on an existing rule.
*/

// hstsMinMaxAge is the shortest HSTS max age accepted, in seconds (1 year)
const hstsMinMaxAge = 31536000

// newUpstreamOption is an upstream in the "upstreams" parameter of /api/proxy/add
type newUpstreamOption struct {
	loadbalance.Upstream
	Disabled bool // Add the upstream without activating it
}

// isValidClientIPPattern checks if the pattern is an IP address, a CIDR or a wildcard like 192.168.0.*
func isValidClientIPPattern(pattern string) bool {
	if _, _, err := net.ParseCIDR(pattern); err == nil {
		return true
	}
	if net.ParseIP(pattern) != nil {
		return true
	}

	parts := strings.Split(pattern, ".")
	if len(parts) != 4 || parts[3] != "*" {
		return false
	}
	for _, part := range parts[:3] {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// parseListeningPorts parses a JSON string array of alternative listening addresses,
// each in the format of ":port" or "ip:port". Empty entries are dropped.
func parseListeningPorts(portsJSON string) ([]string, error) {
	rawPorts := []string{}
	if err := json.Unmarshal([]byte(portsJSON), &rawPorts); err != nil {
		return nil, errors.New("invalid ports JSON: " + err.Error())
	}

	ports := []string{}
	for _, port := range rawPorts {
		port = strings.TrimSpace(port)
		if port == "" || utils.StringInArray(ports, port) {
			continue
		}

		if !strings.Contains(port, ":") {
			return nil, errors.New("invalid port format: " + port + " (must be :port or ip:port)")
		}

		_, portStr, err := net.SplitHostPort(port)
		if err != nil {
			return nil, errors.New("invalid address format: " + port)
		}

		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, errors.New("invalid port number: " + portStr)
		}
		ports = append(ports, port)
	}
	return ports, nil
}

// validateMTLSOptions checks the client certificate settings of a host
func validateMTLSOptions(mode string, cas []string) error {
	if mode != mtls.ModeOff && mode != mtls.ModeOptional && mode != mtls.ModeRequired {
		return errors.New("invalid mode given")
	}
	for _, name := range cas {
		if !mtlsManager.CAExists(name) {
			return errors.New("unknown CA: " + name)
		}
	}
	if mode != mtls.ModeOff && len(cas) == 0 {
		// An empty trust list would lock every client out (required) or never match (optional)
		return errors.New("select at least one client CA")
	}
	return nil
}

// parseNewRuleUpstreams parses the upstreams added next to the primary one, and returns
// the active and the inactive ones. The JSON follows the structure of loadbalance.Upstream,
// with an extra "Disabled" field.
func parseNewRuleUpstreams(upstreamsJSON string, primaryOrigin string) ([]*loadbalance.Upstream, []*loadbalance.Upstream, error) {
	options := []*newUpstreamOption{}
	if err := json.Unmarshal([]byte(upstreamsJSON), &options); err != nil {
		return nil, nil, errors.New("invalid upstream list given")
	}

	active := []*loadbalance.Upstream{}
	inactive := []*loadbalance.Upstream{}
	seenOrigins := []string{primaryOrigin}
	for _, option := range options {
		if option == nil {
			return nil, nil, errors.New("invalid upstream list given")
		}
		upstream := option.Upstream
		upstream.OriginIpOrDomain = strings.TrimSpace(upstream.OriginIpOrDomain)
		if upstream.OriginIpOrDomain == "" {
			return nil, nil, errors.New("upstream origin not set")
		}
		if utils.StringInArray(seenOrigins, upstream.OriginIpOrDomain) {
			return nil, nil, errors.New("upstream " + upstream.OriginIpOrDomain + " is added more than once")
		}
		if upstream.Weight < 0 || upstream.MaxConn < 0 || upstream.RespTimeout < 0 {
			return nil, nil, errors.New("invalid options given for upstream " + upstream.OriginIpOrDomain)
		}
		seenOrigins = append(seenOrigins, upstream.OriginIpOrDomain)

		if option.Disabled {
			inactive = append(inactive, &upstream)
		} else {
			active = append(active, &upstream)
		}
	}
	return active, inactive, nil
}

// parseNewRuleVdirs parses a JSON array of virtual directories
func parseNewRuleVdirs(vdirsJSON string) ([]*dynamicproxy.VirtualDirectoryEndpoint, error) {
	vdirs := []*dynamicproxy.VirtualDirectoryEndpoint{}
	if err := json.Unmarshal([]byte(vdirsJSON), &vdirs); err != nil {
		return nil, errors.New("invalid virtual directory list given")
	}

	seenPaths := []string{}
	for _, vdir := range vdirs {
		if vdir == nil || strings.TrimSpace(vdir.MatchingPath) == "" {
			return nil, errors.New("virtual directory matching path not defined")
		}
		vdir.MatchingPath = strings.TrimSpace(vdir.MatchingPath)
		if !strings.HasPrefix(vdir.MatchingPath, "/") {
			vdir.MatchingPath = "/" + vdir.MatchingPath
		}
		if utils.StringInArray(seenPaths, vdir.MatchingPath) {
			return nil, errors.New("virtual directory " + vdir.MatchingPath + " is added more than once")
		}
		seenPaths = append(seenPaths, vdir.MatchingPath)

		if vdir.BlockAccess {
			// Blocked vdir has no proxy target
			vdir.Domain = ""
			vdir.RequireTLS = false
			vdir.SkipCertValidations = false
			if vdir.BlockStatusCode == 0 {
				vdir.BlockStatusCode = http.StatusForbidden
			}
			if !errorpage.IsErrorStatusCode(vdir.BlockStatusCode) {
				return nil, errors.New("block status code must be between 400 and 599")
			}
			continue
		}

		vdir.BlockStatusCode = 0
		vdir.Domain = strings.TrimSpace(vdir.Domain)
		if vdir.Domain == "" {
			return nil, errors.New("target of virtual directory " + vdir.MatchingPath + " not defined")
		}
	}
	return vdirs, nil
}

// parseNewRuleHeaders parses the header rewrite rules of a new rule. Missing fields
// keep their default value.
func parseNewRuleHeaders(headersJSON string) (*dynamicproxy.HeaderRewriteRules, error) {
	rules := dynamicproxy.GetDefaultHeaderRewriteRules()
	// Decode over the default policy, so features missing from the JSON stay allowed
	rules.PermissionPolicy = permissionpolicy.GetDefaultPermissionPolicy()
	if err := json.Unmarshal([]byte(headersJSON), rules); err != nil {
		return nil, errors.New("invalid header rules given")
	}

	if rules.HSTSMaxAge != 0 && rules.HSTSMaxAge < hstsMinMaxAge {
		return nil, errors.New("invalid HSTS max age given")
	}
	rules.RequestHostOverwrite = strings.TrimSpace(rules.RequestHostOverwrite)
	if !rules.EnablePermissionPolicyHeader {
		rules.PermissionPolicy = nil
	}

	// Add them one by one, so the keys are formatted the same way as in the header editor
	parsed := dynamicproxy.ProxyEndpoint{HeaderRewriteRules: dynamicproxy.GetDefaultHeaderRewriteRules()}
	for _, header := range rules.UserDefinedHeaders {
		if header == nil || strings.TrimSpace(header.Key) == "" {
			return nil, errors.New("HTTP header name not set")
		}
		header.Key = strings.TrimSpace(header.Key)
		if header.IsRemove {
			header.Value = ""
		} else if header.Value == "" {
			return nil, errors.New("HTTP header value of " + header.Key + " not set")
		}
		if parsed.UserDefinedHeaderExists(header.Key) {
			return nil, errors.New("HTTP header " + header.Key + " is added more than once")
		}
		if err := parsed.AddUserDefinedHeader(header); err != nil {
			return nil, err
		}
	}
	rules.UserDefinedHeaders = parsed.HeaderRewriteRules.UserDefinedHeaders
	return rules, nil
}

// parseNewRuleTlsOptions parses the inbound TLS options of a new rule
func parseNewRuleTlsOptions(tlsJSON string) (*tlscert.HostSpecificTlsBehavior, error) {
	options := tlscert.GetDefaultHostSpecificTlsBehavior()
	if err := json.Unmarshal([]byte(tlsJSON), options); err != nil {
		return nil, errors.New("invalid TLS config given")
	}
	if options.PreferredCertificate == nil {
		options.PreferredCertificate = map[string]string{}
	}

	if options.MTLSMode == "" || options.MTLSMode == mtls.ModeOff {
		options.MTLSMode = ""
		options.MTLSCAs = nil
		options.MTLSBypassAuth = false
		return options, nil
	}
	if err := validateMTLSOptions(options.MTLSMode, options.MTLSCAs); err != nil {
		return nil, err
	}
	return options, nil
}

// parseNewRuleBasicAuthExceptions parses the exception rules of Basic Auth
func parseNewRuleBasicAuthExceptions(rulesJSON string) ([]*dynamicproxy.BasicAuthExceptionRule, error) {
	rules := []*dynamicproxy.BasicAuthExceptionRule{}
	if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
		return nil, errors.New("invalid auth exception list given")
	}

	results := []*dynamicproxy.BasicAuthExceptionRule{}
	for _, rule := range rules {
		if rule == nil {
			return nil, errors.New("invalid auth exception list given")
		}
		// Only keep the fields used by the rule type
		switch rule.RuleType {
		case dynamicproxy.AuthExceptionType_Paths:
			prefix := strings.TrimSpace(rule.PathPrefix)
			if prefix == "" {
				return nil, errors.New("path of auth exception not set")
			}
			if !strings.HasPrefix(prefix, "/") {
				prefix = "/" + prefix
			}
			results = append(results, &dynamicproxy.BasicAuthExceptionRule{
				RuleType:            dynamicproxy.AuthExceptionType_Paths,
				PathPrefix:          prefix,
				CaseInsensitive:     rule.CaseInsensitive,
				RFC2396PathMatching: rule.RFC2396PathMatching,
			})
		case dynamicproxy.AuthExceptionType_CIDR:
			cidr := strings.TrimSpace(rule.CIDR)
			if !isValidClientIPPattern(cidr) {
				return nil, errors.New("invalid CIDR, IP, or wildcard given: " + cidr)
			}
			results = append(results, &dynamicproxy.BasicAuthExceptionRule{
				RuleType:        dynamicproxy.AuthExceptionType_CIDR,
				CIDR:            cidr,
				UseTrustedProxy: rule.UseTrustedProxy,
			})
		default:
			return nil, errors.New("invalid exception type given")
		}
	}
	return results, nil
}

// parseNewRuleSSOExceptions parses the exception rules of Zoraxy Auth, OAuth2 and Forward Auth
func parseNewRuleSSOExceptions(rulesJSON string) ([]*dynamicproxy.ZorxAuthExceptionRule, error) {
	rules := []*dynamicproxy.ZorxAuthExceptionRule{}
	if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
		return nil, errors.New("invalid auth exception list given")
	}

	results := []*dynamicproxy.ZorxAuthExceptionRule{}
	for _, rule := range rules {
		if rule == nil {
			return nil, errors.New("invalid auth exception list given")
		}
		// Only keep the fields used by the rule type
		switch rule.RuleType {
		case dynamicproxy.AuthExceptionType_Paths:
			pattern := strings.TrimSpace(rule.PathPattern)
			if pattern == "" {
				return nil, errors.New("path of auth exception not set")
			}
			if rule.IsRegex {
				if _, err := regexp.Compile(pattern); err != nil {
					return nil, errors.New("invalid regex pattern: " + err.Error())
				}
			} else if !strings.HasPrefix(pattern, "/") {
				pattern = "/" + pattern
			}
			results = append(results, &dynamicproxy.ZorxAuthExceptionRule{
				RuleType:    dynamicproxy.AuthExceptionType_Paths,
				PathPattern: pattern,
				IsRegex:     rule.IsRegex,
			})
		case dynamicproxy.AuthExceptionType_CIDR:
			cidr := strings.TrimSpace(rule.CIDR)
			if !isValidClientIPPattern(cidr) {
				return nil, errors.New("invalid CIDR, IP, or wildcard given: " + cidr)
			}
			results = append(results, &dynamicproxy.ZorxAuthExceptionRule{
				RuleType:        dynamicproxy.AuthExceptionType_CIDR,
				CIDR:            cidr,
				UseTrustedProxy: rule.UseTrustedProxy,
			})
		default:
			return nil, errors.New("invalid exception type given")
		}
	}
	return results, nil
}

// newRuleCredential is a user in the "cred" parameter of /api/proxy/add
type newRuleCredential struct {
	Username     string
	Password     string
	PasswordHash string // Used if there is no password, for users taken from a proxy rule config file
}

// parseNewRuleCredentials parses the Basic Auth users of a new rule and hashes their
// passwords. Password hashes are never sent to the front-end, so a user copied from an
// existing rule comes without any of them, and reuses the hash found in templateUsers.
func parseNewRuleCredentials(credJSON string, templateUsers []*dynamicproxy.BasicAuthCredentials) ([]*dynamicproxy.BasicAuthCredentials, error) {
	users := []*newRuleCredential{}
	if err := json.Unmarshal([]byte(credJSON), &users); err != nil {
		return nil, errors.New("invalid user credentials")
	}

	results := []*dynamicproxy.BasicAuthCredentials{}
	for _, user := range users {
		if user == nil {
			return nil, errors.New("invalid user credentials")
		}

		passwordHash := ""
		if user.Password == "" && user.PasswordHash != "" {
			passwordHash = strings.ToLower(user.PasswordHash)
			if hash, err := hex.DecodeString(passwordHash); err != nil || len(hash) != sha512.Size {
				return nil, errors.New("invalid password hash for " + user.Username)
			}
		} else if user.Password == "" {
			for _, templateUser := range templateUsers {
				if templateUser.Username == user.Username {
					passwordHash = templateUser.PasswordHash
					break
				}
			}
		} else if strings.TrimSpace(user.Password) != "" {
			passwordHash = auth.Hash(user.Password)
		}
		if passwordHash == "" {
			return nil, errors.New(user.Username + " has empty password")
		}

		results = append(results, &dynamicproxy.BasicAuthCredentials{
			Username:     user.Username,
			PasswordHash: passwordHash,
		})
	}
	return results, nil
}
