package access

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"

	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	TrustedProxy.go

	Module to handle trusted proxy IPs
*/

//go:embed default_trusted_proxies.csv
var defaultTrustedProxiesCSV string

// Check if an IP is a trusted proxy (supports both single IPs and CIDRs)
func (c *Controller) IsTrustedProxy(ip string) bool {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	// Fast path: exact IP match via direct map lookup - O(1)
	if _, exists := c.TrustedProxies.Load(ip); exists {
		return true
	}

	// Check pre-parsed CIDR ranges (avoids re-parsing on every request)
	c.trustedCIDRMu.RLock()
	defer c.trustedCIDRMu.RUnlock()
	for _, cidr := range c.trustedCIDRs {
		if cidr.Contains(parsedIP) {
			return true
		}
	}

	return false
}

// rebuildTrustedCIDRCache pre-parses all CIDR entries from the trusted proxy list
// so IsTrustedProxy doesn't need to re-parse them on every request.
func (c *Controller) rebuildTrustedCIDRCache() {
	var cidrs []*net.IPNet
	c.TrustedProxies.Range(func(key, value any) bool {
		proxy, ok := value.(TrustedProxy)
		if !ok {
			return true
		}
		if strings.Contains(proxy.IP, "/") {
			_, cidr, err := net.ParseCIDR(proxy.IP)
			if err == nil {
				cidrs = append(cidrs, cidr)
			}
		}
		return true
	})
	c.trustedCIDRMu.Lock()
	c.trustedCIDRs = cidrs
	c.trustedCIDRMu.Unlock()
}

// TrustedProxyExists checks if a trusted proxy entry exists by its exact IP/CIDR key
func (c *Controller) TrustedProxyExists(ip string) bool {
	_, exists := c.TrustedProxies.Load(ip)
	return exists
}

// Add a trusted proxy by IP
func (c *Controller) AddTrustedProxy(ip string, desc string) bool {
	_, exists := c.TrustedProxies.Load(ip)
	if !exists {
		c.TrustedProxies.Store(ip, TrustedProxy{IP: ip, Desc: desc})
		c.rebuildTrustedCIDRCache()
	}
	return !exists
}

// Remove a trusted proxy by IP
func (c *Controller) RemoveTrustedProxy(ip string) bool {
	_, exists := c.TrustedProxies.Load(ip)
	if exists {
		c.TrustedProxies.Delete(ip)
		c.rebuildTrustedCIDRCache()
	}
	return exists
}

// List all trusted proxies
func (c *Controller) ListTrustedProxies() []TrustedProxy {
	var proxies []TrustedProxy
	c.TrustedProxies.Range(func(key, value any) bool {
		proxy, ok := value.(TrustedProxy)
		if ok {
			proxies = append(proxies, proxy)
		}
		return true
	})
	return proxies
}

// Load trusted proxies from file
func (c *Controller) LoadTrustedProxies() error {
	trustedProxies := []TrustedProxy{}

	if !utils.FileExists(c.Options.TrustedProxiesFile) {
		// Load default trusted proxies from embedded CSV and create the config file
		defaultProxies := loadDefaultTrustedProxiesFromCSV()
		data, err := json.MarshalIndent(defaultProxies, "", "  ")
		if err != nil {
			return err
		}
		err = os.WriteFile(c.Options.TrustedProxiesFile, data, 0o775)
		if err != nil {
			return err
		}
		// Load into memory
		for _, proxy := range defaultProxies {
			c.TrustedProxies.Store(proxy.IP, proxy)
		}
		c.rebuildTrustedCIDRCache()
		return nil
	}

	// Load from file
	data, err := os.ReadFile(c.Options.TrustedProxiesFile)
	if err != nil {
		return err
	}

	err = json.Unmarshal(data, &trustedProxies)
	if err != nil {
		return err
	}

	// Load into memory
	for _, proxy := range trustedProxies {
		c.TrustedProxies.Store(proxy.IP, proxy)
	}
	c.rebuildTrustedCIDRCache()

	return nil
}

// GetDefaultTrustedProxies returns the built-in default trusted proxy list
// parsed from the embedded CSV, without modifying the running configuration.
func (c *Controller) GetDefaultTrustedProxies() []TrustedProxy {
	return loadDefaultTrustedProxiesFromCSV()
}

// loadDefaultTrustedProxiesFromCSV parses the embedded CSV and returns TrustedProxy slice
func loadDefaultTrustedProxiesFromCSV() []TrustedProxy {
	var proxies []TrustedProxy
	scanner := bufio.NewScanner(strings.NewReader(defaultTrustedProxiesCSV))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		proxies = append(proxies, TrustedProxy{
			IP:   line,
			Desc: "Cloudflare",
		})
	}
	return proxies
}

// Save trusted proxies to file
func (c *Controller) SaveTrustedProxies() error {
	trustedProxies := c.ListTrustedProxies()
	data, err := json.MarshalIndent(trustedProxies, "", "  ")
	if err != nil {
		return err
	}

	err = os.WriteFile(c.Options.TrustedProxiesFile, data, 0o775)
	return err
}

// The default trusted proxies are the published Cloudflare ranges
var cloudflareCIDRs = func() []*net.IPNet {
	var cidrs []*net.IPNet
	for _, proxy := range loadDefaultTrustedProxiesFromCSV() {
		if _, cidr, err := net.ParseCIDR(proxy.IP); err == nil {
			cidrs = append(cidrs, cidr)
		}
	}
	return cidrs
}()

// CloudflareClientIP returns the client IP reported by Cloudflare, or an empty
// string if the request was not sent by Cloudflare. Other proxies may pass on a
// CF-Connecting-IP header set by the client.
func CloudflareClientIP(r *http.Request) string {
	remoteIP := net.ParseIP(netutils.GetRequesterIPUntrusted(r))
	clientIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))
	if remoteIP == nil || net.ParseIP(clientIP) == nil {
		return ""
	}
	for _, cidr := range cloudflareCIDRs {
		if cidr.Contains(remoteIP) {
			return clientIP
		}
	}
	return ""
}

// GetClientIP returns the client IP based on the access rule's trusted proxy config.
// When TrustProxyHeadersOnly is enabled, proxy headers (X-Forwarded-For, X-Real-IP, etc.)
// are only trusted if the direct connection comes from an IP in the trusted proxy list.
func (s *AccessRule) GetClientIP(r *http.Request) string {
	remoteIP := netutils.GetRequesterIPUntrusted(r)
	if s.TrustProxyHeadersOnly && s.parent != nil && s.parent.IsTrustedProxy(remoteIP) {
		if clientIP := CloudflareClientIP(r); clientIP != "" {
			return clientIP
		}
		return netutils.GetRequesterIP(r)
	}
	return remoteIP
}
