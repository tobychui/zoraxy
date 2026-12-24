package netutils

import (
	"net/netip"
)

const (
	anonymizedIPv4Bits = 24 // Network size kept of an anonymized IPv4 address
	anonymizedIPv6Bits = 48 // Network size kept of an anonymized IPv6 address
)

// AnonymizeIP reduces an IP address to its network, /24 for IPv4 (203.0.113.7 -> 203.0.113.0)
// and /48 for IPv6 (2001:db8:1:2::3 -> 2001:db8:1::). It accepts the same formats as normalizeIP
// and returns "unknown" for anything else, so an unexpected value is never recorded as is.
func AnonymizeIP(addr string) string {
	ip, err := netip.ParseAddr(normalizeIP(addr))
	if err != nil {
		return "unknown"
	}

	ip = ip.Unmap()
	bits := anonymizedIPv6Bits
	if ip.Is4() {
		bits = anonymizedIPv4Bits
	}
	network, err := ip.Prefix(bits)
	if err != nil {
		return "unknown"
	}
	return network.Addr().String()
}
