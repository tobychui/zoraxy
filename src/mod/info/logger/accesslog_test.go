package logger

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// newAccessLogTestLogger creates a logger with the access log turned on
func newAccessLogTestLogger(t *testing.T, config LogConfig) *Logger {
	t.Helper()
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatalf("unable to create logger: %v", err)
	}
	t.Cleanup(l.Close)
	config.AccessLog = true
	if err := l.ApplyLogConfig(&config); err != nil {
		t.Fatalf("unable to apply log config: %v", err)
	}
	return l
}

// serveLogged handles a request the way the proxy does: track it, log it, finish it
func serveLogged(l *Logger, r *http.Request, handler http.HandlerFunc) {
	w, r, done := l.TrackRequest(httptest.NewRecorder(), r)
	defer done()
	handler(w, r)
	l.LogHTTPRequest(r, "host-http", 200, r.Host, "", "192.0.2.10")
}

// readAccessLog returns the entries of a file. Every value must be a string.
func readAccessLog(t *testing.T, filename string) []map[string]string {
	t.Helper()
	content, err := os.ReadFile(filename)
	if err != nil {
		t.Fatalf("unable to read access log: %v", err)
	}
	entries := []map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		entry := map[string]string{}
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatalf("invalid line %q: %v", scanner.Text(), err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("unable to read lines: %v", err)
	}
	return entries
}

func gunzipTestFile(t *testing.T, filename string) string {
	t.Helper()
	compressed, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("%s: %v", filename, err)
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("%s: %v", filename, err)
	}
	unpacked := filepath.Join(t.TempDir(), "unpacked.log")
	if err := os.WriteFile(unpacked, content, 0o644); err != nil {
		t.Fatal(err)
	}
	return unpacked
}

func accessLogPath(l *Logger) string {
	return filepath.Join(l.LogFolder, "access.log")
}

func TestAccessLogEntry(t *testing.T) {
	l := newAccessLogTestLogger(t, LogConfig{})
	r := httptest.NewRequest(http.MethodPost, "/submit?id=1", strings.NewReader("form"))
	r.Host = "App.example.com:8443"
	r.Header.Set("Referer", "https://user:hunter2@www.example.com/page?token=hunter2#top")
	r.Header.Set("User-Agent", "agent \"quoted\"\nsecond line \x1b[31m \xff <b>")
	r.Header.Set("Authorization", "Bearer hunter2")
	r.Header.Set("Cookie", "session=hunter2")

	serveLogged(l, r, func(w http.ResponseWriter, r *http.Request) {
		SetRemoteUser(r, "alice")
		SetUpstreamTime(r, 1500*time.Microsecond)
		// The proxy changes these before the request is logged
		r.Host = "10.0.0.5"
		r.Header.Set("User-Agent", "rewritten")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("hello"))
	})

	entries := readAccessLog(t, accessLogPath(l))
	if len(entries) != 1 {
		t.Fatalf("expected one entry, got %v", entries)
	}
	got := entries[0]
	want := map[string]string{
		"client_ip":     "192.0.2.10",
		"method":        "POST",
		"path":          "/submit?id=1",
		"protocol":      "HTTP/1.1",
		"status":        "201",
		"bytes":         "5",
		"host":          "app.example.com",
		"referrer":      "https://www.example.com/page",
		"user_agent":    "agent \"quoted\"\nsecond line \x1b[31m \ufffd <b>",
		"remote_user":   "alice",
		"upstream_time": "0.002",
		"type":          "host-http",
		"upstream":      "",
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s = %q, want %q", key, got[key], value)
		}
	}
	if len(got) != len(want)+2 {
		t.Errorf("unexpected keys in %v", got)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000-07:00", got["timestamp"]); err != nil {
		t.Errorf("timestamp: %v", err)
	}
	if _, err := strconv.ParseFloat(got["request_time"], 64); err != nil {
		t.Errorf("request_time: %v", err)
	}

	raw, err := os.ReadFile(accessLogPath(l))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("hunter2")) {
		t.Errorf("credentials in the access log: %s", raw)
	}
	if bytes.Count(raw, []byte("\n")) != 1 || bytes.ContainsRune(raw, 0x1b) {
		t.Errorf("control characters are not escaped: %q", raw)
	}
}

// The first line written to the traffic log is the one that handled the request, and a
// request the traffic log leaves out is left out here as well
func TestAccessLogFollowsTrafficLog(t *testing.T) {
	l := newAccessLogTestLogger(t, LogConfig{})
	quiet, _, done := l.TrackRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/quiet", nil))
	http.Error(quiet, "not found", http.StatusNotFound)
	done()

	_, r, done := l.TrackRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/limited", nil))
	l.LogHTTPRequest(r, "ratelimit", 429, r.Host, "", "192.0.2.10")
	l.LogHTTPRequest(r, "host", 307, r.Host, "", "192.0.2.11")
	done()

	entries := readAccessLog(t, accessLogPath(l))
	if len(entries) != 1 {
		t.Fatalf("expected one entry, got %v", entries)
	}
	if got := entries[0]; got["path"] != "/limited" || got["status"] != "429" || got["client_ip"] != "192.0.2.10" {
		t.Errorf("unexpected entry %v", got)
	}
}

func TestAccessLogOnOff(t *testing.T) {
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	configPath := filepath.Join(t.TempDir(), "log_conf.json")

	// Off by default, also with a config file written by an older version
	if err := os.WriteFile(configPath, []byte(`{"enabled":true,"maxSize":"10M","maxBackups":4,"compress":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	config, err := LoadLogConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyLogConfig(config); err != nil {
		t.Fatal(err)
	}
	recorder, request := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)
	if w, r, _ := l.TrackRequest(recorder, request); w != http.ResponseWriter(recorder) || r != request {
		t.Error("requests are tracked while the access log is off")
	}
	if _, err := os.Stat(accessLogPath(l)); !os.IsNotExist(err) {
		t.Errorf("access log created while it is off: %v", err)
	}

	update := func(accessLog bool) {
		t.Helper()
		body, _ := json.Marshal(LogConfig{MaxSize: "10M", MaxBackups: 4, AccessLog: accessLog})
		w := httptest.NewRecorder()
		HandleUpdateLogConfig(configPath, l)(w, httptest.NewRequest(http.MethodPost, "/api/logger/config", bytes.NewReader(body)))
		if !strings.Contains(w.Body.String(), "OK") {
			t.Fatalf("unable to update config: %s", w.Body)
		}
		if config, err := LoadLogConfig(configPath); err != nil || config.AccessLog != accessLog {
			t.Fatalf("accessLog = %t not saved: %v %v", accessLog, config, err)
		}
	}
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }

	update(true)
	serveLogged(l, httptest.NewRequest(http.MethodGet, "/on", nil), ok)
	serveLogged(l, httptest.NewRequest(http.MethodGet, "/off", nil), func(w http.ResponseWriter, r *http.Request) {
		update(false) // Turned off while the request is running
	})
	serveLogged(l, httptest.NewRequest(http.MethodGet, "/off", nil), ok)
	update(true)
	serveLogged(l, httptest.NewRequest(http.MethodGet, "/on-again", nil), ok)

	entries := readAccessLog(t, accessLogPath(l))
	if len(entries) != 2 || entries[0]["path"] != "/on" || entries[1]["path"] != "/on-again" {
		t.Errorf("unexpected entries %v", entries)
	}
}

// A file that cannot be opened is tried again, the option stays on
func TestAccessLogRetriesOpen(t *testing.T) {
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Mkdir(accessLogPath(l), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyLogConfig(&LogConfig{AccessLog: true}); err == nil {
		t.Fatal("expected an error, the access log is a folder")
	}
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }
	serveLogged(l, httptest.NewRequest(http.MethodGet, "/lost", nil), ok)
	if err := os.Remove(accessLogPath(l)); err != nil {
		t.Fatal(err)
	}
	serveLogged(l, httptest.NewRequest(http.MethodGet, "/logged", nil), ok)

	entries := readAccessLog(t, accessLogPath(l))
	if len(entries) != 1 || entries[0]["path"] != "/logged" {
		t.Errorf("unexpected entries %v", entries)
	}
}

// Without a log folder (-log=false) there is no access log
func TestAccessLogWithoutLogFolder(t *testing.T) {
	l, err := NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyLogConfig(&LogConfig{AccessLog: true}); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	recorder, request := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)
	if w, _, _ := l.TrackRequest(recorder, request); w != http.ResponseWriter(recorder) {
		t.Error("requests are tracked without a log folder")
	}
	var none *Logger
	if w, _, _ := none.TrackRequest(recorder, request); w != http.ResponseWriter(recorder) {
		t.Error("requests are tracked without a logger")
	}
}

func TestAccessLogConcurrentRotation(t *testing.T) {
	for _, compress := range []bool{false, true} {
		l := newAccessLogTestLogger(t, LogConfig{Enabled: true, MaxSize: "10K", MaxBackups: 100, Compress: compress})
		const requests = 200
		var wg sync.WaitGroup
		for i := range requests {
			wg.Add(1)
			go func() {
				defer wg.Done()
				serveLogged(l, httptest.NewRequest(http.MethodGet, "/"+strconv.Itoa(i), nil), func(w http.ResponseWriter, r *http.Request) {})
			}()
		}
		wg.Wait()
		l.Close() // Waits for the archives

		seen := map[string]bool{}
		for _, entry := range readAccessLog(t, accessLogPath(l)) {
			seen[entry["path"]] = true
		}
		suffix := ".log"
		if compress {
			suffix = ".log.gz"
		}
		archives, err := filepath.Glob(filepath.Join(l.LogFolder, "access.*-*"))
		if err != nil || len(archives) == 0 {
			t.Fatalf("compress=%t: access log not rotated: %v", compress, err)
		}
		for _, archive := range archives {
			if !strings.HasSuffix(archive, suffix) {
				t.Errorf("compress=%t: unexpected archive %s", compress, archive)
			}
			if compress {
				archive = gunzipTestFile(t, archive)
			}
			for _, entry := range readAccessLog(t, archive) {
				seen[entry["path"]] = true
			}
		}
		if len(seen) != requests {
			t.Errorf("compress=%t: got %d different requests, want %d", compress, len(seen), requests)
		}
	}
}

func TestAccessLogCleanup(t *testing.T) {
	folder := t.TempDir()
	now := time.Now()
	for _, name := range []string{
		"access.20260101-000000.log.gz", "access.20260201-000000.log", "access.20260301-000000.log.gz",
		"access.log", "access.old.log", "zr_2026-1.log",
	} {
		writeTestFile(t, filepath.Join(folder, name), now)
	}
	cleanupAccessLogArchives(folder, accessLogName, 0) // Keeps all of them
	assertFileExists(t, filepath.Join(folder, "access.20260101-000000.log.gz"))
	cleanupAccessLogArchives(folder, accessLogName, 2)
	assertFileMissing(t, filepath.Join(folder, "access.20260101-000000.log.gz"))
	for _, name := range []string{"access.20260201-000000.log", "access.20260301-000000.log.gz", "access.log", "access.old.log", "zr_2026-1.log"} {
		assertFileExists(t, filepath.Join(folder, name))
	}
}

func TestTrackedWriter(t *testing.T) {
	tests := []struct {
		name, method string
		handler      http.HandlerFunc
		status       string
		bytes        string
	}{
		{"implicit status", http.MethodGet, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "abc") }, "200", "3"},
		{"early hints", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusNotFound)
		}, "404", "0"},
		{"second status", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			w.WriteHeader(http.StatusOK)
		}, "502", "0"},
		{"HEAD", http.MethodHead, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "abc") }, "200", "0"},
		{"flush", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flush: %v", err)
			}
			w.WriteHeader(http.StatusTeapot) // Too late
		}, "200", "0"},
		{"no hijacker", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
			// httptest.ResponseRecorder cannot be hijacked, the same as HTTP/2
			if _, ok := w.(http.Hijacker); ok {
				t.Error("writer claims to be a http.Hijacker")
			}
		}, "200", "0"},
	}
	for _, test := range tests {
		l := newAccessLogTestLogger(t, LogConfig{})
		serveLogged(l, httptest.NewRequest(test.method, "/", nil), test.handler)
		entries := readAccessLog(t, accessLogPath(l))
		if len(entries) != 1 || entries[0]["status"] != test.status || entries[0]["bytes"] != test.bytes {
			t.Errorf("%s: got %v, want status %s and %s bytes", test.name, entries, test.status, test.bytes)
		}
	}
}
