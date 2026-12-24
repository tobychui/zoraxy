package netutils_test

import (
	"testing"

	"imuslab.com/zoraxy/mod/netutils"
)

func TestAnonymizeIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.77":                  "203.0.113.0",
		"203.0.113.77:51234":            "203.0.113.0",
		"203.0.113.77, 10.0.0.1":        "203.0.113.0",
		"::ffff:203.0.113.77":           "203.0.113.0",
		"2001:db8:aaaa:bbbb::1":         "2001:db8:aaaa::",
		"[2001:db8:aaaa:bbbb::1]":       "2001:db8:aaaa::",
		"[2001:db8:aaaa:bbbb::1]:51234": "2001:db8:aaaa::",
		"::1":                           "::",
		"":                              "unknown",
		"not an address":                "unknown",
	}
	for in, want := range cases {
		if got := netutils.AnonymizeIP(in); got != want {
			t.Errorf("AnonymizeIP(%q) = %q, want %q", in, got, want)
		}
	}
}
