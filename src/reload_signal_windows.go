//go:build windows

package main

// SetupReloadHandler: Windows has no SIGHUP; POST /api/proxy/reload is the way to reload there.
func SetupReloadHandler() (stop func()) { return func() {} }
