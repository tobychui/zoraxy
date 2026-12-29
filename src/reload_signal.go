//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

/*
SIGHUP reloads the proxy rules from disk (see reload.go).

`systemctl kill -s HUP --kill-whom=main zoraxy` is the call a deployment makes.
The result is one "reload from disk:" line in the system log. Without a handler the
default action of SIGHUP is to end the process, so the handler is installed early in
start up, and a signal that arrives while the rules are still loading is answered with a
log line and otherwise ignored.

The returned function removes the handler and waits for a reload that is running.
The program does not call it; the tests do, before they put the globals back.
*/
func SetupReloadHandler() (stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range c {
			_, _ = runProxyReload("SIGHUP") // it logs its own errors
		}
	}()
	return func() {
		signal.Stop(c)
		close(c)
		<-done
	}
}

// stopReloadTrigger has nothing to stop here: SIGHUP stays handled through the
// shutdown sequence, as removing the handler would let it end the process half way.
func stopReloadTrigger() {}
