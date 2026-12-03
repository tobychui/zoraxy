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
