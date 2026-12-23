package logger

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newJSONTestLogger(t *testing.T, config LogConfig) *Logger {
	t.Helper()
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	if err := l.ApplyLogConfig(&config); err != nil {
		t.Fatal(err)
	}
	return l
}

func readLastEntry(t *testing.T, l *Logger, name string) map[string]string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(l.LogFolder, name))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	entry := map[string]string{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("%v: %q", err, content)
	}
	return entry
}

func logTestRequest(l *Logger, target string, clientIP string) {
	w, r, done := l.TrackRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, target, nil))
	l.LogHTTPRequest(r, "host-http", 200, "app.example.com", "upstream.example.com", clientIP)
	w.WriteHeader(200)
	done()
}

func TestAnonymizeIP(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.77":              "203.0.113.0",
		"::ffff:203.0.113.77":       "203.0.113.0",
		"2001:db8:1:2:3:4:5:6":      "2001:db8:1::",
		"fe80::1%eth0":              "fe80::",
		"203.0.113.77, 192.0.2.199": "",
		"unknown":                   "",
		"":                          "",
	} {
		if got := anonymizeIP(ip); got != want {
			t.Errorf("%q: got %q, want %q", ip, got, want)
		}
	}
}

func TestAccessLogPrivacy(t *testing.T) {
	l := newJSONTestLogger(t, LogConfig{MaxSize: "0", AccessLog: true})
	logTestRequest(l, "/search?q=name", "203.0.113.77")
	entry := readLastEntry(t, l, "access.log")
	if entry["client_ip"] != "203.0.113.77" || entry["path"] != "/search?q=name" || entry["type"] != "host-http" || entry["upstream"] != "upstream.example.com" {
		t.Errorf("got %v", entry)
	}
	if err := l.ApplyLogConfig(&LogConfig{MaxSize: "0", AccessLog: true, AnonymizeIP: true, StripQuery: true}); err != nil {
		t.Fatal(err)
	}
	logTestRequest(l, "/search?q=name", "203.0.113.77")
	if entry := readLastEntry(t, l, "access.log"); entry["client_ip"] != "203.0.113.0" || entry["path"] != "/search" {
		t.Errorf("got %v", entry)
	}
}

func TestSystemLog(t *testing.T) {
	l := newJSONTestLogger(t, LogConfig{MaxSize: "0", AccessLog: true})
	l.Log("cert-renew", "first\nsecond \"quoted\"", errors.New("no answer"), false)
	entry := readLastEntry(t, l, "system.log")
	if entry["level"] != "error" || entry["source"] != "cert-renew" || entry["message"] != "first\nsecond \"quoted\"" || entry["error"] != "no answer" {
		t.Errorf("got %v", entry)
	}
	if _, err := time.Parse(time.RFC3339, entry["timestamp"]); err != nil {
		t.Error(err)
	}
	l.Log("internal", "started", nil, false)
	if entry := readLastEntry(t, l, "system.log"); entry["level"] != "info" || entry["error"] != "" {
		t.Errorf("got %v", entry)
	}
}

func TestTextLogOff(t *testing.T) {
	size := func(l *Logger) int64 {
		info, err := os.Stat(l.CurrentLogFile)
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	l := newJSONTestLogger(t, LogConfig{MaxSize: "0", AccessLog: true, TextLogOff: true})
	l.Log("internal", "message", nil, false)
	logTestRequest(l, "/", "203.0.113.77")
	time.Sleep(100 * time.Millisecond) // The text log is written asynchronously
	if size(l) != 0 {
		t.Error("the text log is still written")
	}
	readLastEntry(t, l, "access.log")
	readLastEntry(t, l, "system.log")

	// Without the JSON logs the text log stays on
	l = newJSONTestLogger(t, LogConfig{MaxSize: "0", TextLogOff: true})
	l.Log("internal", "message", nil, false)
	if size(l) == 0 {
		t.Error("nothing is logged")
	}
}

func TestUnknownHostIsOptional(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		l := newJSONTestLogger(t, LogConfig{MaxSize: "0", AccessLog: true, LogUnknownHosts: enabled})
		_, r, done := l.TrackRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/.env", nil))
		l.LogUnknownHost(r, http.StatusNotFound, "203.0.113.77")
		done()
		content, _ := os.ReadFile(filepath.Join(l.LogFolder, "access.log"))
		if logged := strings.Contains(string(content), `"type":"root-notfound"`); logged != enabled {
			t.Errorf("enabled %t: got %q", enabled, content)
		}
	}
}

func TestRetention(t *testing.T) {
	l := newJSONTestLogger(t, LogConfig{MaxSize: "0", AccessLog: true, RetentionDays: 7})
	now := time.Now()
	archive := func(name string, days int, extension string) string {
		return filepath.Join(l.LogFolder, name+"."+now.AddDate(0, 0, -days).Add(time.Minute).Format(archiveTime)+extension)
	}
	keep := []string{archive("access", 7, ".log"), archive("system", 2, ".log.gz"), filepath.Join(l.LogFolder, "zr_2020-1.20200101-000000.log"), filepath.Join(l.LogFolder, "access.20201399-000000.log")}
	remove := []string{archive("access", 8, ".log"), archive("access", 30, ".log.gz"), archive("system", 8, ".log")}
	for _, name := range append(append([]string{}, keep...), remove...) {
		if err := os.WriteFile(name, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l.access.maintain()
	l.system.maintain()
	for _, name := range keep {
		if _, err := os.Stat(name); err != nil {
			t.Errorf("removed too early: %v", err)
		}
	}
	for _, name := range remove {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Errorf("%s is still there", filepath.Base(name))
		}
	}
}

func TestDailyFileWithRetention(t *testing.T) {
	for _, days := range []int{0, 7} {
		folder := t.TempDir()
		file := filepath.Join(folder, "access.log")
		if err := os.WriteFile(file, []byte("{\"path\":\"/yesterday\"}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		yesterday := time.Now().AddDate(0, 0, -1)
		if err := os.Chtimes(file, yesterday, yesterday); err != nil {
			t.Fatal(err)
		}
		l, err := NewLogger("zr", folder)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.ApplyLogConfig(&LogConfig{MaxSize: "0", AccessLog: true, RetentionDays: days}); err != nil {
			t.Fatal(err)
		}
		logTestRequest(l, "/today", "203.0.113.77")
		l.Close()
		content, _ := os.ReadFile(file)
		archives, _ := filepath.Glob(filepath.Join(folder, "access.*.log"))
		if rotated := !strings.Contains(string(content), "/yesterday"); rotated != (days > 0) || len(archives) != min(days, 1) || !strings.Contains(string(content), "/today") {
			t.Errorf("%d days: %d archives, file %q", days, len(archives), content)
		}
	}
}

func TestLogConfigValidation(t *testing.T) {
	l := newJSONTestLogger(t, LogConfig{MaxSize: "0"})
	for body, ok := range map[string]bool{
		`{"maxSize":"0","maxBackups":1}`:                                       true,
		`{"maxSize":"0","maxBackups":1,"accessLog":true,"textLogOff":true}`:    true,
		`{"maxSize":"0","maxBackups":1,"textLogOff":true}`:                     false,
		`{"maxSize":"0","maxBackups":1,"retentionDays":-1}`:                    false,
		`{"maxSize":"0","maxBackups":1,"retentionDays":9999999999}`:            false,
		`{"maxSize":"0","maxBackups":1,"accessLog":true,"retentionDays":3650}`: true,
	} {
		config := filepath.Join(t.TempDir(), "log.json")
		recorder := httptest.NewRecorder()
		HandleUpdateLogConfig(config, l)(recorder, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		if got := !strings.Contains(recorder.Body.String(), "error"); got != ok {
			t.Errorf("%s: got %s", body, recorder.Body)
		}
	}
}
