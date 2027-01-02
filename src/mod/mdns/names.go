package mdns

import (
	"net"
	"strconv"
	"strings"
	"unicode"
)

// Takes the place of characters that are not supported in a name
const substituteChar = '_'

// Decode the \DDD and \X escape sequences used by the DNS library for non-ASCII
// bytes, so names in other languages are returned as UTF-8 text
func decodeDNSText(raw string) string {
	decoded := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			if i+3 < len(raw) {
				if code, err := strconv.ParseUint(raw[i+1:i+4], 10, 8); err == nil {
					decoded = append(decoded, byte(code))
					i += 3
					continue
				}
			}
			i++
		}
		decoded = append(decoded, raw[i])
	}
	return string(decoded)
}

// Host names can use letters, combining marks and digits of any language
func toHostName(raw string) string {
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.L, unicode.M, unicode.N) || strings.ContainsRune("-_.", r) {
			return r
		}
		return substituteChar
	}, decodeDNSText(raw))
}

// TXT values are free-form text, so spaces and common punctuation are kept as well
func toDisplayText(raw string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || strings.ContainsRune("<>&\"'`\\", r) {
			return substituteChar
		}
		return r
	}, decodeDNSText(raw))
}

// Split a comma separated mac_addr value into its MAC addresses
func parseMacAddrs(raw string) []string {
	macAddrs := []string{}
	for _, macAddr := range strings.Split(raw, ",") {
		macAddr = strings.TrimSpace(macAddr)
		if _, err := net.ParseMAC(macAddr); err == nil {
			macAddrs = append(macAddrs, macAddr)
		}
	}
	return macAddrs
}
