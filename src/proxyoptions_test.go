package main

import (
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
)

func TestIsValidClientIPPattern(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.0/24": true,
		"192.168.1.1":    true,
		"192.168.1.*":    true,
		"::1":            true,
		"fe80::/10":      true,
		"":               false,
		"192.168.*.*":    false,
		"192.168.300.*":  false,
		"example.com":    false,
	}
	for pattern, want := range cases {
		if got := isValidClientIPPattern(pattern); got != want {
			t.Errorf("%q: expected %v, got %v", pattern, want, got)
		}
	}
}

func TestParseListeningPorts(t *testing.T) {
	ports, err := parseListeningPorts(`[" :8080 ", "192.168.1.1:8081", "", ":8080"]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || ports[0] != ":8080" || ports[1] != "192.168.1.1:8081" {
		t.Fatalf("unexpected ports: %v", ports)
	}

	for _, invalid := range []string{`["8080"]`, `[":0"]`, `[":70000"]`, `[":http"]`, `":8080"`} {
		if _, err := parseListeningPorts(invalid); err == nil {
			t.Errorf("%s: expected an error", invalid)
		}
	}
}

func TestParseNewRuleUpstreams(t *testing.T) {
	active, inactive, err := parseNewRuleUpstreams(`[
		{"OriginIpOrDomain": " 10.0.0.2:80 ", "RequireTLS": true, "Weight": 0, "RespTimeout": 5000},
		{"OriginIpOrDomain": "10.0.0.3:80", "Weight": 2, "Disabled": true}
	]`, "10.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].OriginIpOrDomain != "10.0.0.2:80" || !active[0].RequireTLS || active[0].RespTimeout != 5000 {
		t.Fatalf("unexpected active upstreams: %+v", active)
	}
	if len(inactive) != 1 || inactive[0].OriginIpOrDomain != "10.0.0.3:80" || inactive[0].Weight != 2 {
		t.Fatalf("unexpected inactive upstreams: %+v", inactive)
	}

	for _, invalid := range []string{
		`[{"OriginIpOrDomain": "10.0.0.1:80"}]`, // Same as the primary upstream
		`[{"OriginIpOrDomain": "a:80"}, {"OriginIpOrDomain": "a:80"}]`,
		`[{"OriginIpOrDomain": " "}]`,
		`[{"OriginIpOrDomain": "a:80", "Weight": -1}]`,
		`[null]`,
		`{}`,
	} {
		if _, _, err := parseNewRuleUpstreams(invalid, "10.0.0.1:80"); err == nil {
			t.Errorf("%s: expected an error", invalid)
		}
	}
}

func TestParseNewRuleVdirs(t *testing.T) {
	vdirs, err := parseNewRuleVdirs(`[
		{"MatchingPath": "app/", "Domain": "10.0.0.2:80", "RequireTLS": true, "BlockStatusCode": 404},
		{"MatchingPath": "/admin", "Domain": "10.0.0.3", "RequireTLS": true, "BlockAccess": true}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	if vdirs[0].MatchingPath != "/app/" || !vdirs[0].RequireTLS || vdirs[0].BlockStatusCode != 0 {
		t.Errorf("unexpected proxy vdir: %+v", vdirs[0])
	}
	if vdirs[1].Domain != "" || vdirs[1].RequireTLS || vdirs[1].BlockStatusCode != 403 {
		t.Errorf("unexpected block vdir: %+v", vdirs[1])
	}

	for _, invalid := range []string{
		`[{"MatchingPath": "", "Domain": "a"}]`,
		`[{"MatchingPath": "/a"}]`,
		`[{"MatchingPath": "/a", "Domain": "a"}, {"MatchingPath": "a", "Domain": "b"}]`,
		`[{"MatchingPath": "/a", "BlockAccess": true, "BlockStatusCode": 200}]`,
	} {
		if _, err := parseNewRuleVdirs(invalid); err == nil {
			t.Errorf("%s: expected an error", invalid)
		}
	}
}

func TestParseNewRuleHeaders(t *testing.T) {
	rules, err := parseNewRuleHeaders(`{
		"UserDefinedHeaders": [
			{"Key": "x-from-proxy", "Value": "1", "Direction": 0},
			{"Key": "Server", "Value": "ignored", "Direction": 1, "IsRemove": true}
		],
		"RequestHostOverwrite": " app.internal ",
		"HSTSMaxAge": 31536000,
		"EnablePermissionPolicyHeader": true,
		"PermissionPolicy": {"camera": []}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.UserDefinedHeaders) != 2 || rules.UserDefinedHeaders[0].Key != "X-From-Proxy" || rules.UserDefinedHeaders[1].Value != "" {
		t.Errorf("unexpected custom headers: %+v", rules.UserDefinedHeaders)
	}
	if rules.RequestHostOverwrite != "app.internal" {
		t.Errorf("unexpected host overwrite: %q", rules.RequestHostOverwrite)
	}
	// Features that are not in the request keep the default of allow all
	if len(rules.PermissionPolicy.Camera) != 0 || len(rules.PermissionPolicy.Microphone) != 1 {
		t.Errorf("unexpected permission policy: %+v", rules.PermissionPolicy)
	}

	rules, err = parseNewRuleHeaders(`{}`)
	if err != nil {
		t.Fatal(err)
	}
	if rules.PermissionPolicy != nil || rules.HSTSMaxAge != 0 || rules.UserDefinedHeaders == nil {
		t.Errorf("empty options should give the default rules, got %+v", rules)
	}

	for _, invalid := range []string{
		`{"HSTSMaxAge": 60}`,
		`{"UserDefinedHeaders": [{"Key": "", "Value": "1"}]}`,
		`{"UserDefinedHeaders": [{"Key": "X-A", "Value": ""}]}`,
		`{"UserDefinedHeaders": [{"Key": "X-A", "Value": "1"}, {"Key": "x-a", "Value": "2"}]}`,
	} {
		if _, err := parseNewRuleHeaders(invalid); err == nil {
			t.Errorf("%s: expected an error", invalid)
		}
	}
}

func TestParseNewRuleTlsOptions(t *testing.T) {
	options, err := parseNewRuleTlsOptions(`{"DisableSNI": true, "MTLSMode": "off", "MTLSCAs": ["old"], "MTLSBypassAuth": true}`)
	if err != nil {
		t.Fatal(err)
	}
	if !options.DisableSNI || options.MTLSBypassAuth || len(options.MTLSCAs) != 0 || options.PreferredCertificate == nil {
		t.Errorf("unexpected TLS options: %+v", options)
	}

	// Required without any trusted CA would lock everyone out
	for _, invalid := range []string{`{"MTLSMode": "required"}`, `{"MTLSMode": "sometimes"}`} {
		if _, err := parseNewRuleTlsOptions(invalid); err == nil {
			t.Errorf("%s: expected an error", invalid)
		}
	}
}

func TestParseNewRuleAuthExceptions(t *testing.T) {
	basic, err := parseNewRuleBasicAuthExceptions(`[
		{"RuleType": 0, "PathPrefix": "public/", "CIDR": "ignored", "RFC2396PathMatching": true},
		{"RuleType": 1, "CIDR": "10.0.0.*", "UseTrustedProxy": true}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	if basic[0].PathPrefix != "/public/" || basic[0].CIDR != "" || !basic[0].RFC2396PathMatching || !basic[1].UseTrustedProxy {
		t.Errorf("unexpected basic auth exceptions: %+v %+v", basic[0], basic[1])
	}
	// An empty prefix would match every path and turn authentication off
	for _, invalid := range []string{`[{"RuleType": 0}]`, `[{"RuleType": 1, "CIDR": "nope"}]`, `[{"RuleType": 9}]`} {
		if _, err := parseNewRuleBasicAuthExceptions(invalid); err == nil {
			t.Errorf("basic %s: expected an error", invalid)
		}
	}

	sso, err := parseNewRuleSSOExceptions(`[{"RuleType": 0, "PathPattern": "^/api/.*$", "IsRegex": true}, {"RuleType": 0, "PathPattern": "pub/"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if sso[0].PathPattern != "^/api/.*$" || sso[1].PathPattern != "/pub/" {
		t.Errorf("unexpected SSO exceptions: %+v %+v", sso[0], sso[1])
	}
	for _, invalid := range []string{`[{"RuleType": 0}]`, `[{"RuleType": 0, "PathPattern": "(", "IsRegex": true}]`, `[{"RuleType": 1}]`} {
		if _, err := parseNewRuleSSOExceptions(invalid); err == nil {
			t.Errorf("SSO %s: expected an error", invalid)
		}
	}
}

func TestParseNewRuleCredentials(t *testing.T) {
	templateUsers := []*dynamicproxy.BasicAuthCredentials{{Username: "alice", PasswordHash: "hash-of-alice"}}

	users, err := parseNewRuleCredentials(`[{"Username": "alice", "Password": ""}, {"Username": "bob", "Password": "secret"}]`, templateUsers)
	if err != nil {
		t.Fatal(err)
	}
	if users[0].PasswordHash != "hash-of-alice" || users[1].PasswordHash != auth.Hash("secret") {
		t.Errorf("unexpected credentials: %+v %+v", users[0], users[1])
	}

	// No password, and nobody to copy it from
	if _, err := parseNewRuleCredentials(`[{"Username": "bob", "Password": ""}]`, templateUsers); err == nil {
		t.Error("expected an error for a user without password")
	}
	if _, err := parseNewRuleCredentials(`[{"Username": "alice", "Password": "  "}]`, templateUsers); err == nil {
		t.Error("expected an error for a blank password")
	}
}

func TestParseNewRuleCredentialsWithHash(t *testing.T) {
	hash := auth.Hash("secret")
	users, err := parseNewRuleCredentials(`[
		{"Username": "alice", "PasswordHash": "`+strings.ToUpper(hash)+`"},
		{"Username": "bob", "Password": "newer", "PasswordHash": "`+hash+`"}
	]`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if users[0].PasswordHash != hash {
		t.Errorf("unexpected hash for alice: %s", users[0].PasswordHash)
	}
	if users[1].PasswordHash != auth.Hash("newer") {
		t.Error("the password of bob should be used instead of the hash")
	}

	for _, invalid := range []string{"secret", hash[2:], hash[:len(hash)-2] + "zz"} {
		if _, err := parseNewRuleCredentials(`[{"Username": "alice", "PasswordHash": "`+invalid+`"}]`, nil); err == nil {
			t.Errorf("%s: expected an error", invalid)
		}
	}
}
