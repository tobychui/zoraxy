//go:build !windows

package main

import (
	"os"
	"syscall"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
)

// SIGHUP must reload and must not end the process.
func TestReloadOnSIGHUP(t *testing.T) {
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone))
	stop := SetupReloadHandler()
	t.Cleanup(stop) // runs before the globals are put back, and waits for a reload still running
	writeRuleFile(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward))

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ep, err := dynamicProxyRouter.LoadProxy("a.example.net"); err == nil && ep.AuthenticationProvider.AuthMethod == dynamicproxy.AuthMethodForward {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("SIGHUP did not apply the changed rule file")
}
