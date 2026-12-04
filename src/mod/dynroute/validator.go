package dynroute

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// Validator enforces the pre-dial security boundary. Every check here runs
// before any upstream connection is established.
type Validator struct {
	nets []*net.IPNet
}

// NewValidator compiles the administrator configured CIDR allow-list.
func NewValidator(cfg *Config) (*Validator, error) {
	v := &Validator{}
	for _, cidr := range cfg.AllowedSubnets {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed subnet %q: %w", cidr, err)
		}
		v.nets = append(v.nets, n)
	}
	if len(v.nets) == 0 {
		return nil, errors.New("no allowed subnets configured (fail closed)")
	}
	return v, nil
}

// Validate checks a route description returned by Lua.
func (v *Validator) Validate(route *ResolvedRoute, cfg *Config) error {
	if route == nil {
		return errors.New("empty route")
	}
	if route.Scheme != "http" && route.Scheme != "https" {
		return errors.New("invalid scheme (only http/https allowed)")
	}
	if len(route.Upstream) == 0 || len(route.Upstream) > 128 {
		return errors.New("invalid upstream length")
	}
	ipStr, _, err := ParseUpstream(route.Upstream)
	if err != nil {
		return err
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return errors.New("invalid upstream IP")
	}
	if ip.To4() == nil && !cfg.AllowIPv6 {
		return errors.New("IPv6 upstreams are disabled by administrator policy")
	}
	for _, n := range v.nets {
		if n.Contains(ip) {
			return nil
		}
	}
	return errors.New("upstream IP is outside administrator allowed subnets")
}

// IsNoAuthPermitted enforces that auth=false can only come from administrator
// configuration, never from a request parameter or an untrusted script field.
func IsNoAuthPermitted(host string, rule *Rule, cfg *Config) bool {
	if rule == nil || !rule.AllowNoAuth {
		return false
	}
	for _, allowed := range cfg.Auth.AdminNoAuthHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return true
		}
	}
	return false
}
