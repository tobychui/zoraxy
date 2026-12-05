package acme_test

import (
	"encoding/json"
	"testing"

	"github.com/go-acme/lego/v5/certcrypto"
	"imuslab.com/zoraxy/mod/acme"
)

// Test that every supported key type name maps to the right lego key type and back
func TestParseKeyType(t *testing.T) {
	cases := map[string]certcrypto.KeyType{
		"":        certcrypto.RSA2048, // default, as before this option existed
		"rsa2048": certcrypto.RSA2048,
		"rsa3072": certcrypto.RSA3072,
		"rsa4096": certcrypto.RSA4096,
		"ec256":   certcrypto.EC256,
		"ec384":   certcrypto.EC384,
		" EC384 ": certcrypto.EC384, // case and spaces are ignored
	}
	for name, want := range cases {
		got, err := acme.ParseKeyType(name)
		if err != nil {
			t.Fatalf("ParseKeyType(%q) returned error: %v", name, err)
		}
		if got != want {
			t.Errorf("ParseKeyType(%q) = %v, want %v", name, got, want)
		}
		if name != "" && name != " EC384 " && acme.KeyTypeName(got) != name {
			t.Errorf("KeyTypeName(%v) = %q, want %q", got, acme.KeyTypeName(got), name)
		}
	}
}

// Test that unknown or unsupported key types are rejected
func TestParseKeyTypeRejectsUnknown(t *testing.T) {
	for _, name := range []string{"rsa1024", "rsa8192", "ec521", "P384", "2048", "ed25519"} {
		if _, err := acme.ParseKeyType(name); err == nil {
			t.Errorf("ParseKeyType(%q) should fail", name)
		}
	}
}

// Test that a certificate info file written before this option still loads and
// resolves to the RSA 2048 default, and that the field round-trips
func TestCertInfoKeyTypeCompatibility(t *testing.T) {
	legacy := `{"acme_name":"Let's Encrypt","acme_url":"","skip_tls":false,"dns":true,"prop_time":600,"dnsServers":null,"disable_recursive_nss_check":false,"disable_authoritative_nss_check":false}`
	info := acme.CertificateInfoJSON{}
	if err := json.Unmarshal([]byte(legacy), &info); err != nil {
		t.Fatal(err)
	}
	if info.KeyType != "" {
		t.Fatalf("legacy file KeyType = %q, want empty", info.KeyType)
	}
	if kt, _ := acme.ParseKeyType(info.KeyType); kt != certcrypto.RSA2048 {
		t.Fatalf("legacy file resolves to %v, want RSA 2048", kt)
	}

	info.KeyType = "ec384"
	b, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	back := acme.CertificateInfoJSON{}
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.KeyType != "ec384" {
		t.Fatalf("round trip KeyType = %q, want ec384", back.KeyType)
	}
}
