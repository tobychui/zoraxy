package logger

/*
	JSON Log Options

	Retention, privacy and system messages of the JSON logs. The text log
	(zr_YYYY-M.log) is deprecated and is not changed by any of them.
*/

import (
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	systemLogName    = "system"
	maxRetentionDays = 3650
	archiveTime      = "20060102-150405"
)

// systemLogEntry is a line of the system log
type systemLogEntry struct {
	Timestamp string `json:"timestamp"` // RFC 3339 with UTC offset
	Level     string `json:"level"`     // info or error
	Source    string `json:"source"`    // Part of Zoraxy that wrote the message
	Message   string `json:"message"`
	Error     string `json:"error"` // Empty if the level is info
}

func (l *Logger) logSystemEntry(source string, message string, originalError error) {
	if l.system == nil || !l.system.enabled.Load() {
		return
	}
	entry := systemLogEntry{
		Timestamp: time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		Level:     "info",
		Source:    source,
		Message:   message,
	}
	if originalError != nil {
		entry.Level = "error"
		entry.Error = originalError.Error()
	}
	l.system.write(&entry)
}

// LogUnknownHost adds a request for a host without proxy rule to the access log, if that is
// turned on. The text log never had these requests.
func (l *Logger) LogUnknownHost(r *http.Request, statusCode int, clientIP string) {
	if l == nil || l.access == nil || !l.access.logUnknownHosts.Load() {
		return
	}
	markLogged(r, "root-notfound", statusCode, "", clientIP)
}

// isTextLogOff reports whether the text log is turned off, see LogConfig.TextLogOff
func (l *Logger) isTextLogOff() bool {
	return l.textLogOff != nil && l.textLogOff.Load()
}

func (a *accessLog) setOptions(config *LogConfig) {
	if a == nil {
		return
	}
	a.anonymizeIP.Store(config.AnonymizeIP)
	a.stripQuery.Store(config.StripQuery)
	a.logUnknownHosts.Store(config.LogUnknownHosts)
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

// maintain archives the last day and removes expired archives, also if nothing is logged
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
	}
	removeExpiredArchives(filepath.Dir(a.filename), a.name, a.retention, time.Now())
}

// removeExpiredArchives removes the archives that were closed more than the given number
// of days ago. 0 keeps all of them.
func removeExpiredArchives(folder string, name string, days int, now time.Time) {
	if days <= 0 {
		return
	}
	archives, err := filepath.Glob(filepath.Join(folder, name+".????????-??????.log*"))
	if err != nil {
		return
	}
	limit := now.AddDate(0, 0, -days)
	for _, archive := range archives {
		stamp, _, _ := strings.Cut(strings.TrimPrefix(filepath.Base(archive), name+"."), ".")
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
