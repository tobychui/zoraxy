//go:build windows

package main

// SetupReloadHandler: Windows has no SIGHUP, so no handler is installed there.
func SetupReloadHandler() (stop func()) { return func() {} }
