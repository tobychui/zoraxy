package logger

/*
	Access Log

	Optional JSON access log for log analysis tools. It holds one JSON object
	per line for every request that is written to the traffic log, with the
	fields that are only known once the request is finished (bytes sent and
	durations). The traffic log itself is not changed by this option.
*/

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The filename is fixed, as tools that follow a log expect it at the same path.
// It must not start with the prefix of the system log, see cleanupOldBackups
const accessLogName = "access"

// accessLogEntry is a line of the access log. All values are strings, the same as
// in a JSON log_format of nginx, and are empty if there is nothing to report.
type accessLogEntry struct {
	ClientIP     string `json:"client_ip"`
	Timestamp    string `json:"timestamp"` // End of the request, RFC 3339 with UTC offset
	Method       string `json:"method"`
	Path         string `json:"path"` // Request URI with query string, as in the traffic log
	Protocol     string `json:"protocol"`
	Status       int    `json:"status,string"`
	Bytes        int64  `json:"bytes,string"` // Response body, or bytes sent on an upgraded connection
	Host         string `json:"host"`
	Referrer     string `json:"referrer"` // Without query string
	UserAgent    string `json:"user_agent"`
	RemoteUser   string `json:"remote_user"`   // Only set after a successful login
	RequestTime  string `json:"request_time"`  // Seconds, from the request header to the end of the response
	UpstreamTime string `json:"upstream_time"` // Seconds until the upstream sent its response header
	Type         string `json:"type"`          // What handled the request, the same as [router:] in the traffic log
	Upstream     string `json:"upstream"`      // Host the request was sent to
}

/*
	Log file
*/

// accessLog is a file with one JSON object per line, used for access.log and system.log
type accessLog struct {
	name    string // Filename without extension
	enabled atomic.Bool

	// What to leave out of an entry, see jsonlog.go
	anonymizeIP     atomic.Bool
	stripQuery      atomic.Bool
	logUnknownHosts atomic.Bool

	mu          sync.Mutex // Protects the fields below
	filename    string
	file        *os.File // Nil if turned off or if the file cannot be opened
	size        int64
	day         string // Day of the last entry
	rotate      RotateOption
	retention   int // Days to keep the archives, 0 for no limit
	writeFailed bool

	archiveMu sync.Mutex     // One archive at a time
	archives  sync.WaitGroup // Archives being compressed
}

// setAccessLog turns the access log on or off and applies the rotation options
func (l *Logger) setAccessLog(enabled bool, rotate RotateOption) error {
	return errors.Join(l.access.set(l.LogFolder, enabled, rotate), l.system.set(l.LogFolder, enabled, rotate))
}

func (a *accessLog) set(folder string, enabled bool, rotate RotateOption) error {
	if a == nil {
		// Logging to file is disabled
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rotate = rotate
	if !enabled {
		a.close()
		return nil
	}
	a.filename = filepath.Join(folder, a.name+".log")
	a.enabled.Store(true) // Also if the file cannot be opened now, write tries it again
	if a.file == nil {
		return a.open()
	}
	return nil
}

// closeAccessLog stops the access log and waits for the archives being compressed
func (l *Logger) closeAccessLog() {
	for _, a := range []*accessLog{l.access, l.system} {
		if a == nil {
			continue
		}
		a.mu.Lock()
		a.close()
		a.mu.Unlock()
		a.archives.Wait()
	}
}

func (a *accessLog) open() error {
	f, err := os.OpenFile(a.filename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	a.file = f
	a.size = info.Size()
	a.day = dayOf(info.ModTime())
	return nil
}

func (a *accessLog) close() {
	a.enabled.Store(false)
	if a.file != nil {
		if err := a.file.Close(); err != nil {
			log.Println("Error closing access log file:", err)
		}
		a.file = nil
	}
}

// write appends an entry to the file
func (a *accessLog) write(entry any) {
	var line bytes.Buffer
	encoder := json.NewEncoder(&line) // Escapes control characters, replaces invalid UTF-8 and ends with a line break
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(entry); err != nil {
		log.Println("Unable to encode access log entry:", err)
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled.Load() {
		// Turned off while the request was running
		return
	}
	if a.file == nil {
		if err := a.open(); err != nil {
			a.reportWriteError(err)
			return
		}
	}
	today := dayOf(time.Now())
	full := a.rotate.Enabled && a.size > 0 && a.size+int64(line.Len()) > a.rotate.MaxSize
	if full || a.dayIsOver(today) {
		if err := a.rotateFile(); err != nil {
			log.Println("Access log rotation error:", err)
		}
		if a.file == nil {
			return
		}
	}
	n, err := a.file.Write(line.Bytes())
	a.size += int64(n)
	a.day = today
	a.reportWriteError(err)
}

// reportWriteError prints an error once, not for every request until it is solved
func (a *accessLog) reportWriteError(err error) {
	if err != nil && !a.writeFailed {
		log.Println("Unable to write access log:", err)
	}
	a.writeFailed = err != nil
}

// rotateFile renames the current file and starts a new one. The caller holds the lock.
func (a *accessLog) rotateFile() error {
	folder := filepath.Dir(a.filename)
	archive := filepath.Join(folder, a.name+"."+time.Now().Format("20060102-150405")+".log")
	for _, existing := range []string{archive, archive + ".gz"} {
		if _, err := os.Lstat(existing); err == nil {
			// Already rotated within this second, continue with the current file
			return nil
		}
	}

	if err := a.file.Close(); err != nil {
		log.Println("Error closing access log file:", err)
	}
	a.file = nil
	renameErr := os.Rename(a.filename, archive)
	if err := a.open(); err != nil {
		return err
	}
	if renameErr != nil {
		return renameErr
	}

	// Compressing a large file takes a while, do not keep the requests waiting for it
	rotate, retention := a.rotate, a.retention
	a.archives.Add(1)
	go func() {
		defer a.archives.Done()
		a.archiveMu.Lock()
		defer a.archiveMu.Unlock()
		if rotate.Compress {
			if err := compressFile(archive); err != nil {
				log.Println("Unable to compress access log:", err)
			} else {
				_ = os.Remove(archive)
			}
		}
		if rotate.Enabled {
			cleanupAccessLogArchives(folder, a.name, rotate.MaxBackups)
		}
		removeExpiredArchives(folder, a.name, retention, time.Now())
	}()
	return nil
}

// cleanupAccessLogArchives removes the oldest archives, maxBackups <= 0 keeps all of them
func cleanupAccessLogArchives(folder string, name string, maxBackups int) {
	archives, err := filepath.Glob(filepath.Join(folder, name+".????????-??????.log*"))
	if err != nil || maxBackups <= 0 || len(archives) <= maxBackups {
		return
	}
	sort.Strings(archives) // The name holds the time, so this is oldest first
	for _, old := range archives[:len(archives)-maxBackups] {
		if err := os.Remove(old); err != nil && !os.IsNotExist(err) {
			log.Println("Unable to remove old access log:", err)
		}
	}
}

/*
	Request tracking
*/

type trackedRequestKey struct{}

// trackedRequest collects the access log entry of a running request
type trackedRequest struct {
	entry  accessLogEntry
	logged bool         // The request is written to the traffic log
	status atomic.Int32 // Status code sent to the client, 0 if none was sent
	bytes  atomic.Int64
}

func getTrackedRequest(r *http.Request) *trackedRequest {
	t, _ := r.Context().Value(trackedRequestKey{}).(*trackedRequest)
	return t
}

// TrackRequest prepares a request for the access log. The request must be served with
// the returned writer and request, and done must be called when it is finished. If
// the access log is off, it returns the given writer and request as they are.
func (l *Logger) TrackRequest(w http.ResponseWriter, r *http.Request) (writer http.ResponseWriter, request *http.Request, done func()) {
	if l == nil || l.access == nil || !l.access.enabled.Load() {
		return w, r, func() {}
	}

	start := time.Now()
	// The proxy rewrites the request on its way to the upstream, so read it now
	t := &trackedRequest{entry: accessLogEntry{
		Method:    r.Method,
		Path:      stripURLCredentials(r.RequestURI),
		Protocol:  r.Proto,
		Host:      hostWithoutPort(r.Host),
		UserAgent: r.UserAgent(),
	}}
	referrer, _, _ := strings.Cut(r.Referer(), "?")
	referrer, _, _ = strings.Cut(referrer, "#")
	t.entry.Referrer = stripURLCredentials(referrer)

	writer = newTrackedWriter(w, t, r.Method == http.MethodHead)
	request = r.WithContext(context.WithValue(r.Context(), trackedRequestKey{}, t))
	return writer, request, func() {
		if !t.logged {
			return
		}
		if status := int(t.status.Load()); status != 0 {
			t.entry.Status = status
		}
		t.entry.Bytes = t.bytes.Load()
		now := time.Now()
		t.entry.Timestamp = now.Format("2006-01-02T15:04:05.000-07:00")
		t.entry.RequestTime = formatSeconds(now.Sub(start))
		if l.access.anonymizeIP.Load() {
			t.entry.ClientIP = anonymizeIP(t.entry.ClientIP)
		}
		if l.access.stripQuery.Load() {
			t.entry.Path, _, _ = strings.Cut(t.entry.Path, "?")
		}
		l.access.write(&t.entry)
	}
}

// SetRemoteUser sets the user of the access log entry. Only call this with a user that
// has been authenticated, not with a name taken from the request.
func SetRemoteUser(r *http.Request, username string) {
	if t := getTrackedRequest(r); t != nil {
		t.entry.RemoteUser = username
	}
}

// SetUpstreamTime sets the upstream response time of the access log entry
func SetUpstreamTime(r *http.Request, latency time.Duration) {
	if t := getTrackedRequest(r); t != nil && latency > 0 {
		t.entry.UpstreamTime = formatSeconds(latency)
	}
}

// markLogged is called for every request written to the traffic log. A request can be
// written there more than once, the first call is the one that handled it.
func markLogged(r *http.Request, reqclass string, statusCode int, upstreamHostname string, clientIP string) {
	if t := getTrackedRequest(r); t != nil && !t.logged {
		t.logged = true
		t.entry.Status = statusCode
		t.entry.ClientIP = clientIP
		t.entry.Type = reqclass
		t.entry.Upstream = upstreamHostname
	}
}

func formatSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', 3, 64)
}

func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}

var urlCredentials = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/?#]*@`)

// stripURLCredentials removes user:password@ from an absolute URL
func stripURLCredentials(u string) string {
	return urlCredentials.ReplaceAllString(u, "$1")
}
