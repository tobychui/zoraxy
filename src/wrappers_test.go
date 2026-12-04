package main

import (
	"sync"
	"testing"
)

func TestLookupRuleCount(t *testing.T) {
	m := &sync.Map{}
	m.Store("exact.example.com", 5)
	m.Store("219-40000.ez.213470.xyz", 12)
	m.Store("141-40000.ez.213470.xyz", 7)
	m.Store("other.domain", 3)

	if got := lookupRuleCount(m, "exact.example.com"); got != 5 {
		t.Fatalf("exact = %d, want 5", got)
	}
	if got := lookupRuleCount(m, "*.ez.213470.xyz"); got != 19 {
		t.Fatalf("wildcard = %d, want 19", got)
	}
	if got := lookupRuleCount(m, "*.nope.com"); got != 0 {
		t.Fatalf("nomatch = %d, want 0", got)
	}
	// '?' single-char wildcard also works.
	if got := lookupRuleCount(m, "exa?.t.example.com"); got != 0 {
		t.Fatalf("qmark = %d, want 0", got)
	}
}
