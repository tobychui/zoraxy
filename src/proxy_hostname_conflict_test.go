package main

import (
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
)

func TestProxyHostnameConflictIncludesAliases(t *testing.T) {
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{})
	if err != nil {
		t.Fatal(err)
	}
	owner := dynamicproxy.GetDefaultProxyEndpoint()
	owner.ProxyType = dynamicproxy.ProxyTypeHost
	owner.RootOrMatchingDomain = "existing.example"
	owner.MatchingDomainAlias = []string{"alias.example"}
	if err := router.AddProxyRouteToRuntime(&owner); err != nil {
		t.Fatal(err)
	}
	if !proxyHostnameConflict(router, "ALIAS.EXAMPLE") {
		t.Fatal("expected hostname collision with existing alias")
	}
}
