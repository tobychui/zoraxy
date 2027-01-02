package mdns

import (
	"fmt"
	"strings"
	"testing"
)

func TestBuildMacAddrTXT(t *testing.T) {
	if got := buildMacAddrTXT(nil); got != "mac_addr=" {
		t.Fatalf("unexpected record for no addresses: %q", got)
	}

	macs := []string{}
	for i := 0; i < 40; i++ {
		macs = append(macs, fmt.Sprintf("02:00:00:00:00:%02x", i))
	}

	if got, want := buildMacAddrTXT(macs[:2]), "mac_addr="+macs[0]+","+macs[1]; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	got := buildMacAddrTXT(macs)
	if len(got) > maxTXTStringLength {
		t.Fatalf("record is %d bytes, limit is %d", len(got), maxTXTStringLength)
	}
	// 13 whole addresses are the most that fit, in their original order
	if want := "mac_addr=" + strings.Join(macs[:13], ","); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Names in the form returned by the DNS library, with non-ASCII bytes escaped
func TestToHostName(t *testing.T) {
	tests := map[string]string{
		"DS920-plus_2.local.":                "DS920-plus_2.local.",
		`\229\174\182\229\186\173NAS.local.`: string([]rune{0x5BB6, 0x5EAD}) + "NAS.local.",
		`caf\195\169.local.`:                 "caf" + string(rune(0xE9)) + ".local.",
		`Toby\'s\ NAS.local.`:                "Toby_s_NAS.local.",
		`\255\254.local.`:                    "__.local.",
		"rack<1>/a=b`c`.local.":              "rack_1__a_b_c_.local.",
		`\060b\062.local.`:                   "_b_.local.",
		`trailing\`:                          "trailing_",
		`short\25`:                           "short25",
	}
	for raw, want := range tests {
		if got := toHostName(raw); got != want {
			t.Errorf("toHostName(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestToDisplayText(t *testing.T) {
	tests := map[string]string{
		"Network Gateway (v3.3.6)":    "Network Gateway (v3.3.6)",
		`\232\183\175\231\148\177 X1`: string([]rune{0x8DEF, 0x7531}) + " X1",
		`<b>\"A\" & 'B'</b>`:          "_b__A_ _ _B__/b_",
		`line\010break`:               "line_break",
	}
	for raw, want := range tests {
		if got := toDisplayText(raw); got != want {
			t.Errorf("toDisplayText(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseMacAddrs(t *testing.T) {
	got := parseMacAddrs("02:11:22:33:44:55, 02-11-22-33-44-66,,<b>,0a:00:00:01")
	if want := "02:11:22:33:44:55|02-11-22-33-44-66"; strings.Join(got, "|") != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := parseMacAddrs(""); got == nil || len(got) != 0 {
		t.Fatalf("expected an empty list, got %#v", got)
	}
}
