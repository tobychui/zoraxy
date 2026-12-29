package logger

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testCutoff = time.Date(2026, time.December, 10, 0, 0, 0, 0, time.Local)
	testRecent = time.Date(2026, time.December, 12, 0, 0, 0, 0, time.Local)
)

const (
	expiredEntries = "undated line above the first entry\n" +
		"[2026-12-08 10:00:00.000000] [internal] [system:info] old\n" +
		"undated second line of the old entry\n" +
		"2026/12/09 23:59:59 [2026-12-09 23:59:59.999999] [internal] [system:info] old with prefix\n"
	keptEntries = "[2026-12-10 00:00:00.000000] [internal] [system:info] new\n" +
		"undated second line of the new entry\n" +
		"2026/12/11 08:00:00 [2026-12-11 08:00:00.000000] [internal] [system:info] new with prefix\n" +
		"[2026-12-11 09:00:00.000000] [internal] [system:info] no line break at the end"
)

func writeLogFile(t *testing.T, path string, content string, modTime time.Time) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var dst io.Writer = file
	if strings.HasSuffix(path, ".gz") {
		compressor := gzip.NewWriter(file)
		defer func() { _ = compressor.Close() }()
		dst = compressor
		if _, err := io.WriteString(dst, content); err != nil {
			t.Fatal(err)
		}
		if err := compressor.Close(); err != nil {
			t.Fatal(err)
		}
	} else if _, err := io.WriteString(dst, content); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatal(err)
	}
}

func readLogFile(t *testing.T, path string) string {
	t.Helper()
	reader, closeFile, err := openLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFile()
	content, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestDeleteEntriesBeforeArchivedLogs(t *testing.T) {
	dir := t.TempDir()
	l := &Logger{Prefix: "zr", LogFolder: dir}
	path := func(name string) string { return filepath.Join(dir, name) }

	// Files that contain both expired and valid entries
	mixed := []string{"zr_2026-12.log", "zr_2026-12.20261212-010101.log", "zr_2026-12.20261212-020202.log.gz"}
	for _, name := range mixed {
		writeLogFile(t, path(name), expiredEntries+keptEntries, testRecent)
	}

	// Older versions created zip files with the .gz extension
	legacyZip := path("zr_2026-12.log.20261212-030303.log.gz")
	zipFile, err := os.Create(legacyZip)
	if err != nil {
		t.Fatal(err)
	}
	zipWriter := zip.NewWriter(zipFile)
	entry, err := zipWriter.Create("zr_2026-12.log")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, expiredEntries+keptEntries); err != nil {
		t.Fatal(err)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(legacyZip, testRecent, testRecent); err != nil {
		t.Fatal(err)
	}

	// Files that are expired completely, by the last write or by the content
	writeLogFile(t, path("zr_2026-7.log"), "no timestamp at all\n", testCutoff.Add(-time.Second))
	writeLogFile(t, path("zr_2026-8.20260801-010101.log.gz"), expiredEntries, testRecent)

	// Files that must not be touched
	untouched := []string{"zr_2027-1.log", "nginx_2026-12.log", "zr_2026-12.log.bak", "zr_notes.log", "syslog"}
	writeLogFile(t, path(untouched[0]), keptEntries, testRecent)
	for _, name := range untouched[1:] {
		writeLogFile(t, path(name), expiredEntries, testCutoff.AddDate(-1, 0, 0))
	}

	// Left behind by an interrupted cleanup
	writeLogFile(t, path(".retention-123.tmp"), expiredEntries, testRecent)

	result, err := l.DeleteEntriesBefore(context.Background(), testCutoff)
	if err != nil {
		t.Fatal(err)
	}
	if result.RemovedFiles != 2 || result.RemovedLines != 4*4 {
		t.Errorf("unexpected result: %+v", result)
	}

	for _, name := range append(mixed, filepath.Base(legacyZip)) {
		if got := readLogFile(t, path(name)); got != keptEntries {
			t.Errorf("%s: unexpected content %q", name, got)
		}
		info, err := os.Stat(path(name))
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(testRecent) {
			t.Errorf("%s: modification time changed to %v", name, info.ModTime())
		}
	}
	assertFileMissing(t, path("zr_2026-7.log"))
	assertFileMissing(t, path("zr_2026-8.20260801-010101.log.gz"))
	assertFileMissing(t, path(".retention-123.tmp"))
	if got := readLogFile(t, path(untouched[0])); got != keptEntries {
		t.Errorf("file without expired entries was changed: %q", got)
	}
	for _, name := range untouched[1:] {
		if got := readLogFile(t, path(name)); got != expiredEntries {
			t.Errorf("%s does not belong to the logger but was changed: %q", name, got)
		}
	}
}

func TestDeleteEntriesBeforeReportsBrokenFile(t *testing.T) {
	dir := t.TempDir()
	l := &Logger{Prefix: "zr", LogFolder: dir}
	broken := filepath.Join(dir, "zr_2026-11.20261101-010101.log.gz")
	if err := os.WriteFile(broken, []byte("not compressed"), 0o644); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(dir, "zr_2026-12.log")
	writeLogFile(t, valid, expiredEntries+keptEntries, testRecent)
	if err := os.Chtimes(broken, testRecent, testRecent); err != nil {
		t.Fatal(err)
	}

	if _, err := l.DeleteEntriesBefore(context.Background(), testCutoff); err == nil || !strings.Contains(err.Error(), filepath.Base(broken)) {
		t.Errorf("expected an error naming the broken file, got %v", err)
	}
	assertFileExists(t, broken)
	if got := readLogFile(t, valid); got != keptEntries {
		t.Errorf("a broken file stopped the cleanup of other files: %q", got)
	}
}

// No entry may get lost if requests are logged during the cleanup
func TestDeleteEntriesBeforeWhileLogging(t *testing.T) {
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	yesterday := time.Now().AddDate(0, 0, -1).Format(time.DateOnly)
	for i := 0; i < 5000; i++ {
		l.writeLine(fmt.Sprintf("[%s 10:00:00.000000] expired %d", yesterday, i))
	}

	const writers, linesPerWriter = 8, 1000
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < linesPerWriter; i++ {
				l.Log("test", "kept", nil, false)
			}
		}()
	}

	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	result, err := l.DeleteEntriesBefore(context.Background(), today)
	if err != nil {
		t.Fatal(err)
	}
	if result.RemovedLines != 5000 {
		t.Errorf("expected 5000 removed lines, got %+v", result)
	}
	wg.Wait()
	l.Log("test", "after the cleanup", nil, false)

	content := readLogFile(t, l.CurrentLogFile)
	if strings.Contains(content, "expired") {
		t.Error("expired entries are still in the log")
	}
	if got := strings.Count(content, " kept\n"); got != writers*linesPerWriter {
		t.Errorf("expected %d kept entries, got %d", writers*linesPerWriter, got)
	}
	if !strings.HasSuffix(content, "after the cleanup\n") {
		t.Error("logging did not continue after the cleanup")
	}
}

func TestLogHTTPRequestAnonymizesClientIP(t *testing.T) {
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	logRequest := func(clientIP string) string {
		t.Helper()
		before := len(readLogFile(t, l.CurrentLogFile))
		l.LogHTTPRequest(httptest.NewRequest("GET", "/index.html", nil), "host-http", 200, "example.com", "", clientIP)
		for i := 0; i < 200; i++ {
			if content := readLogFile(t, l.CurrentLogFile); len(content) > before {
				return content[before:]
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("request was not logged")
		return ""
	}

	if line := logRequest("203.0.113.77"); !strings.Contains(line, "[client: 203.0.113.77]") {
		t.Errorf("full IP expected by default: %s", line)
	}
	l.SetClientIPAnonymization(true)
	if line := logRequest("203.0.113.77"); !strings.Contains(line, "[client: 203.0.113.0]") {
		t.Errorf("anonymized IP expected: %s", line)
	}
}
