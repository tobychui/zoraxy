package zorxauth

/*
	redirect.go

	Validation of the caller supplied "redirect" values of the login flow.

	A one-time session_id is handed to the redirect host in a query string, so
	whoever runs that host can read it. It must therefore only ever be sent to a
	host that this Zoraxy instance protects with ZorxAuth. Every handler that
	hands out a session_id has to go through resolveLoginTarget first.
*/

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// HostResolver reports whether hostname (lower case, without port) is served by
// an enabled proxy rule that uses ZorxAuth as its authentication provider
type HostResolver func(hostname string) bool

// loginTarget is a validated destination to send the user to after login
type loginTarget struct {
	url       *url.URL
	host      string // normalized hostname, see normalizeHostname
	isGateway bool   // target is the gateway itself, which needs no session_id
}

// SetHostResolver registers the lookup used to validate login redirects.
// Until it is set, every redirect to a host other than the gateway is rejected.
func (ar *AuthRouter) SetHostResolver(resolver HostResolver) {
	ar.hostResolver.Store(&resolver)
}

// isProtectedHost reports whether hostname is protected by ZorxAuth
func (ar *AuthRouter) isProtectedHost(hostname string) bool {
	resolver := ar.hostResolver.Load()
	return resolver != nil && *resolver != nil && (*resolver)(hostname)
}

// resolveLoginTarget parses and validates a redirect target. gatewayHost is the
// Host of the request to the gateway.
func (ar *AuthRouter) resolveLoginTarget(rawURL, gatewayHost string) (*loginTarget, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("redirect target must be an absolute http or https URL")
	}
	if u.User != nil || u.Hostname() == "" {
		return nil, errors.New("redirect target has an invalid host")
	}

	target := &loginTarget{url: u, host: normalizeHostname(u.Host)}
	if ar.isGatewayOrigin(u.Host, gatewayHost) {
		target.isGateway = true
		return target, nil
	}
	if !ar.isProtectedHost(target.host) {
		return nil, errors.New("redirect host is not protected by ZorxAuth (a host matched only by a broad wildcard like * must be added to the proxy rule as an alias)")
	}
	return target, nil
}

// isGatewayOrigin reports whether targetHost is the gateway, either as addressed
// by the current request or as configured in the SSO redirect URL
func (ar *AuthRouter) isGatewayOrigin(targetHost, gatewayHost string) bool {
	if sameHostAndPort(targetHost, gatewayHost) {
		return true
	}
	ssoBase, err := ensureAbsoluteHTTPURL(ar.Options.SSORedirectURL, "https")
	if err != nil {
		return false
	}
	u, err := url.Parse(ssoBase)
	return err == nil && sameHostAndPort(targetHost, u.Host)
}

// sessionSetURL returns the session set endpoint on the target host
func (ar *AuthRouter) sessionSetURL(target *loginTarget) string {
	return target.url.Scheme + "://" + target.url.Host + "/" + strings.TrimPrefix(ar.Options.SSOSessionSetURL, "/")
}

// safeCallbackRedirect returns rawURL if it stays on requestHost, otherwise "/"
func safeCallbackRedirect(rawURL, requestHost string) string {
	const fallback = "/"
	u, err := url.Parse(rawURL)
	if err != nil || u.User != nil {
		return fallback
	}

	if u.Scheme == "" && u.Host == "" {
		// Browsers read "/\" as "//". Reject a backslash anywhere in the path, as
		// http.Redirect cleans the path and would turn "/./\host" into "/\host"
		path := rawURL
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.Contains(path, "\\") {
			return fallback
		}
		return rawURL
	}

	if (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" &&
		normalizeHostname(u.Host) == normalizeHostname(requestHost) {
		return rawURL
	}
	return fallback
}

// normalizeHostname strips the port and IPv6 brackets from a host and lower cases it
func normalizeHostname(hostport string) string {
	return strings.ToLower(strings.Trim(hostnameOnly(hostport), "[]"))
}

// sameHostAndPort compares two hosts including their port. The default ports are
// treated as no port, since the scheme is not always known behind a proxy.
func sameHostAndPort(a, b string) bool {
	return normalizeHostname(a) == normalizeHostname(b) && nonDefaultPort(a) == nonDefaultPort(b)
}

func nonDefaultPort(hostport string) string {
	_, port, err := net.SplitHostPort(hostport)
	if err != nil || port == "80" || port == "443" {
		return ""
	}
	return port
}
