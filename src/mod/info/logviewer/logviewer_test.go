package logviewer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validRouterLine = "[2026-12-03 10:11:12.000000] [router:host-http] [origin:example.com] [client: 1.2.3.4] [useragent: curl/8.0] GET /index.html 200"

func writeLog(t *testing.T, lines ...string) *Viewer {
	t.Helper()
	dir := t.TempDir()
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "zr_test.log"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return NewLogViewer(&ViewerOption{RootFolder: dir})
}

func loadSummary(t *testing.T, v *Viewer) LogSummary {
	t.Helper()
	js, err := v.LoadLogSummary("zr_test")
	if err != nil {
		t.Fatalf("LoadLogSummary returned error: %v", err)
	}
	var s LogSummary
	if err := json.Unmarshal([]byte(js), &s); err != nil {
		t.Fatalf("invalid summary json: %v", err)
	}
	return s
}

func TestLoadLogSummaryMalformedLines(t *testing.T) {
	malformed := []string{
		"[router:x]",
		"] [router:y]",
		"]]]][router:",
		"[] [router:z]",
		"[2026-12] [router:z]",
		"[2026-12-xx 00:00:00] [router:a] [origin:other.com] GET / 200",
		"[2026-12-00 00:00:00] [router:a] [origin:other.com] GET / 200",
		"[2026-12-99 00:00:00] [router:a] [origin:other.com] GET / 200",
		"[aaaaaaaaaaaaaaa] [router:a] [origin:other.com]",
		"2026/12/03 [router:a] [origin:other.com]",
		"[router:a] [origin:other.com] [client: ] [useragent: ] GET",
		"[router:",
		"[",
		"]",
		"x [router: GET ",
	}
	v := writeLog(t, append(malformed, validRouterLine)...)
	s := loadSummary(t, v)

	if s.TotalReqests != 1 {
		t.Errorf("expected 1 request, got %d", s.TotalReqests)
	}
	if s.TopOrigins["example.com"] != 1 {
		t.Errorf("expected example.com to be counted once, got %v", s.TopOrigins)
	}
	if _, ok := s.TopOrigins["other.com"]; ok {
		t.Errorf("unexpected origin in summary: %v", s.TopOrigins)
	}
}

func TestLoadLogSummarySkipsSystemLines(t *testing.T) {
	v := writeLog(
		t,
		"[2026-12-03 10:00:00.000000] [internal] [system:info] reloaded [router:x] [origin:other.com]",
		validRouterLine,
	)
	s := loadSummary(t, v)
	if s.TotalReqests != 1 {
		t.Errorf("expected 1 request, got %d", s.TotalReqests)
	}
	if _, ok := s.TopOrigins["other.com"]; ok {
		t.Errorf("unexpected origin in summary: %v", s.TopOrigins)
	}
}

func TestLoadLogSummaryPrefixedFormat(t *testing.T) {
	v := writeLog(
		t,
		"2026/12/03 10:11:12 [2026-12-03 10:11:12.000000] [router:host-http] [origin:example.com] [client: 1.2.3.4] [useragent: curl/8.0] GET /a 404",
	)
	s := loadSummary(t, v)
	if s.TotalReqests != 1 || s.TotalErrors != 1 {
		t.Errorf("expected 1 request with 1 error, got %d requests / %d errors", s.TotalReqests, s.TotalErrors)
	}
	if s.HiPerSite["example.com"][2] != 1 {
		t.Errorf("expected hit on day 3, got %v", s.HiPerSite["example.com"])
	}
}

func TestHandleLogErrorSummaryMalformedLines(t *testing.T) {
	v := writeLog(
		t,
		"[router:x]",
		"] [router:y]",
		"[",
		"[router:",
		"[2026-12-03 10:11:12.000000] [router:host-http] [origin:example.com] [client: 1.2.3.4] [useragent: curl/8.0] GET /missing 404",
	)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/log/errors?file=zr_test", nil)
	v.HandleLogErrorSummary(rec, req)
	if !strings.Contains(rec.Body.String(), "404") {
		t.Errorf("expected the 404 line in the error summary, got %s", rec.Body.String())
	}
}
