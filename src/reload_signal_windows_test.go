//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
)

// startReloadTrigger runs one rule with no auth, with the trigger file check in a tmp
// folder of its own. The rule file then asks for forward auth, so a test can tell
// whether a reload has happened.
func startReloadTrigger(t *testing.T) (path string, stop func()) {
	t.Helper()
	dir := newProxyTestEnv(t)
	startWithFiles(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodNone))

	oldTmp := TMP_FOLDER
	t.Cleanup(func() { TMP_FOLDER = oldTmp })
	TMP_FOLDER = filepath.Join(t.TempDir(), "tmp")

	stop = SetupReloadHandler()
	t.Cleanup(stop) // runs before the globals are put back, and waits for a reload still running
	writeRuleFile(t, dir, testRule("a.example.net", "127.0.0.1:19001", dynamicproxy.AuthMethodForward))
	return filepath.Join(TMP_FOLDER, reloadTriggerName), stop
}

// touch does what the documented PowerShell line does.
func touch(t *testing.T, path string) {
	t.Helper()
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
}

// waitFor reports whether done became true within a few check intervals.
func waitFor(done func() bool) bool {
	deadline := time.Now().Add(3 * reloadTriggerInterval)
	for time.Now().Before(deadline) {
		if done() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func reloaded(t *testing.T) func() bool {
	return func() bool {
		return runtimeAuthMethod(t, "a.example.net") == dynamicproxy.AuthMethodForward
	}
}

func fileExists(path string) func() bool {
	return func() bool {
		_, err := os.Stat(path)
		return err == nil
	}
}

func TestReloadOnTriggerFileChange(t *testing.T) {
	path, _ := startReloadTrigger(t)
	if !fileExists(path)() {
		t.Fatal("the trigger file was not created")
	}
	if waitFor(reloaded(t)) {
		t.Fatal("reloaded without a change to the trigger file")
	}
	touch(t, path)
	if !waitFor(reloaded(t)) {
		t.Fatal("the changed trigger file did not apply the changed rule file")
	}
}

func TestReloadTriggerFileDeleteIsNotARequest(t *testing.T) {
	path, _ := startReloadTrigger(t)
	if err := os.RemoveAll(TMP_FOLDER); err != nil {
		t.Fatal(err)
	}
	if !waitFor(fileExists(path)) {
		t.Fatal("the trigger file was not created again")
	}
	if waitFor(reloaded(t)) {
		t.Fatal("deleting the trigger file must not reload")
	}
	touch(t, path)
	if !waitFor(reloaded(t)) {
		t.Fatal("the recreated trigger file does not work")
	}
}

func TestReloadTriggerWaitsForStartUp(t *testing.T) {
	path, _ := startReloadTrigger(t)
	proxyRulesLoaded.Store(false)
	touch(t, path)
	if waitFor(reloaded(t)) {
		t.Fatal("reloaded before the rules were loaded")
	}
	proxyRulesLoaded.Store(true)
	if !waitFor(reloaded(t)) {
		t.Fatal("a request made during start up was lost")
	}
}

// The shutdown sequence removes the tmp folder after this, and it must stay removed.
func TestReloadTriggerStopsForShutdown(t *testing.T) {
	path, stop := startReloadTrigger(t)
	stopReloadTrigger()
	stop() // a second stop is harmless
	touch(t, path)
	if waitFor(reloaded(t)) {
		t.Fatal("reloaded after the check was stopped")
	}
	if err := os.RemoveAll(TMP_FOLDER); err != nil {
		t.Fatal(err)
	}
	if waitFor(fileExists(path)) {
		t.Fatal("the trigger file came back after the check was stopped")
	}
}
