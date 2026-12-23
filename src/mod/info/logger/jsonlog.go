package logger

/*
	JSON Access Log Options

	What the access log leaves out and how long it is kept. The text log
	(zr_YYYY-M.log) is not changed by any of them.
*/

import (
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxRetentionDays = 3650
	archiveTime      = "20060102-150405"
)

func (a *accessLog) setOptions(config *LogConfig) {
	if a == nil {
		return
	}
	a.anonymizeIP.Store(config.AnonymizeIP)
	a.stripQuery.Store(config.StripQuery)
	a.mu.Lock()
	a.retention = config.RetentionDays
	a.mu.Unlock()
}

/*
	Retention
*/

func dayOf(t time.Time) string {
	return t.Format("2006-01-02")
}

// dayIsOver reports whether the file has entries of another day. With a retention time
// each day gets its own archive, so that old entries can be removed. The caller holds the lock.
func (a *accessLog) dayIsOver(today string) bool {
	return a.retention > 0 && a.size > 0 && a.day != today
}

// RemoveExpiredLogs runs the retention check now instead of at the next full hour. Call it
// once at startup, so that a server that restarts often does not keep its archives.
func (l *Logger) RemoveExpiredLogs() {
	l.access.maintain()
}

// maintain archives the last day and removes expired archives, also if nothing is logged
// or if the access log is turned off
func (a *accessLog) maintain() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.retention <= 0 || a.filename == "" {
		return
	}
	if a.file != nil && a.dayIsOver(dayOf(time.Now())) {
		if err := a.rotateFile(); err != nil {
			log.Println("Access log rotation error:", err)
		}
	} else if !a.enabled.Load() {
		a.archiveLeftover()
	}
	removeExpiredArchives(filepath.Dir(a.filename), a.retention, time.Now())
}

// archiveLeftover archives the file that is left when the access log is turned off. Its last
// entry is as old as the file, so that is the time in the name. The caller holds the lock.
func (a *accessLog) archiveLeftover() {
	info, err := os.Stat(a.filename)
	if err != nil || info.Size() == 0 || dayOf(info.ModTime()) == dayOf(time.Now()) {
		return
	}
	archive := filepath.Join(filepath.Dir(a.filename), accessLogName+"."+info.ModTime().Format(archiveTime)+".log")
	if _, err := os.Lstat(archive); err == nil {
		return
	}
	if err := os.Rename(a.filename, archive); err != nil {
		log.Println("Unable to archive access log:", err)
	}
}

// removeExpiredArchives removes the archives that were closed more than the given number
// of days ago. 0 keeps all of them.
func removeExpiredArchives(folder string, days int, now time.Time) {
	if days <= 0 {
		return
	}
	archives, err := filepath.Glob(filepath.Join(folder, accessLogName+".????????-??????.log*"))
	if err != nil {
		return
	}
	limit := now.AddDate(0, 0, -days)
	for _, archive := range archives {
		stamp, _, _ := strings.Cut(strings.TrimPrefix(filepath.Base(archive), accessLogName+"."), ".")
		closed, err := time.ParseInLocation(archiveTime, stamp, time.Local)
		if err != nil || !closed.Before(limit) {
			continue
		}
		if err := os.Remove(archive); err != nil && !os.IsNotExist(err) {
			log.Println("Unable to remove expired log:", err)
		}
	}
}

/*
	Privacy
*/

// anonymizeIP cuts an address to its /24 (IPv4) or /48 (IPv6) network. Anything that is
// not an address is left out.
func anonymizeIP(ip string) string {
	address, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	address = address.Unmap()
	bits := 48
	if address.Is4() {
		bits = 24
	}
	network, err := address.Prefix(bits)
	if err != nil {
		return ""
	}
	return network.Addr().String()
}
