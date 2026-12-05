package acme

import (
	"fmt"
	"strings"

	"github.com/go-acme/lego/v5/certcrypto"
)

// Certificate key types that can be requested from the ACME CA. The names are
// stored in each certificate's info JSON (key_type) so renewals keep the key.
var keyTypes = map[string]certcrypto.KeyType{
	"rsa2048": certcrypto.RSA2048,
	"rsa3072": certcrypto.RSA3072,
	"rsa4096": certcrypto.RSA4096,
	"ec256":   certcrypto.EC256,
	"ec384":   certcrypto.EC384,
}

// DefaultKeyType is used when no key type is given or saved. It matches the key
// type Zoraxy has always requested.
const DefaultKeyType = "rsa2048"

// ParseKeyType converts a key type name (case-insensitive) into a lego key type.
// An empty name returns the default (RSA 2048).
func ParseKeyType(name string) (certcrypto.KeyType, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = DefaultKeyType
	}
	kt, ok := keyTypes[name]
	if !ok {
		return "", fmt.Errorf("unsupported certificate key type %q (supported: rsa2048, rsa3072, rsa4096, ec256, ec384)", name)
	}
	return kt, nil
}

// KeyTypeName returns the name stored in the certificate info JSON for a lego key type.
func KeyTypeName(kt certcrypto.KeyType) string {
	for name, v := range keyTypes {
		if v == kt {
			return name
		}
	}
	return DefaultKeyType
}
