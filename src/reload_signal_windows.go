//go:build windows

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

/*
Windows has no SIGHUP, so a reload of the proxy rules (see reload.go) is requested
through a trigger file in the tmp folder. Changing its modified time reloads:

	(Get-Item .\tmp\config_reload.trigger).LastWriteTime = Get-Date

The time is checked on an interval instead of watching for file events, which can
report one save more than once. Deleting the file is not a request to reload, as
the shutdown sequence and cleanup tools delete it too: it is only created again.
The result is one "reload from disk:" line in the system log.
*/

const (
	reloadTriggerName     = "config_reload.trigger"
	reloadTriggerInterval = time.Second
)

var (
	reloadTriggerLock sync.Mutex
	reloadTriggerStop func()
)

// SetupReloadHandler creates the trigger file and starts checking it. The returned
// function stops the checking and waits for a reload that is running.
func SetupReloadHandler() (stop func()) {
	path := filepath.Join(TMP_FOLDER, reloadTriggerName)

	lastModified, err := createReloadTrigger(path)
	if errors.Is(err, fs.ErrExist) {
		// Left over from a run that did not shut down cleanly: not a new request
		var info os.FileInfo
		if info, err = os.Stat(path); err == nil {
			lastModified = info.ModTime()
		}
	}
	if err != nil {
		reloadLog("reload from disk: trigger file "+path+" not ready", err)
	}
	fullPath, err := filepath.Abs(path)
	if err != nil {
		fullPath = path
	}

	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(reloadTriggerInterval)
		defer ticker.Stop()
		announced := false
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
			}

			// A request made during start up waits until the rules are loaded
			if !proxyRulesLoaded.Load() {
				continue
			}
			if !announced {
				// Not logged at set up, which runs before the system log is open
				announced = true
				reloadLog("reload from disk: change the modified time of "+fullPath+" to reload the proxy rules", nil)
			}

			info, err := os.Stat(path)
			if errors.Is(err, fs.ErrNotExist) {
				// If something else created it first, the next check sees its time as a change
				if created, err := createReloadTrigger(path); err == nil {
					lastModified = created
				}
				continue
			}
			if err != nil || info.ModTime().Equal(lastModified) {
				continue
			}

			// Noted before the reload, so a change made while it runs gets its own reload
			lastModified = info.ModTime()
			_, _ = runProxyReload("trigger file") // it logs its own errors
		}
	}()

	var once sync.Once
	stop = func() {
		once.Do(func() { close(quit) })
		<-done
	}

	reloadTriggerLock.Lock()
	defer reloadTriggerLock.Unlock()
	reloadTriggerStop = stop
	return stop
}

// createReloadTrigger creates an empty trigger file and returns its modified time.
// A file that is already there is left alone and reported as fs.ErrExist.
func createReloadTrigger(path string) (time.Time, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o775); err != nil {
		return time.Time{}, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return time.Time{}, err
	}
	if err := file.Close(); err != nil {
		return time.Time{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

// stopReloadTrigger is called by the shutdown sequence before it removes the tmp
// folder and closes what a reload uses.
func stopReloadTrigger() {
	reloadTriggerLock.Lock()
	stop := reloadTriggerStop
	reloadTriggerLock.Unlock()
	if stop != nil {
		stop()
	}
}
