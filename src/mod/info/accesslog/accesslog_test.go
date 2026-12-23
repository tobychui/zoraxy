package accesslog

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func entryLine(at time.Time, host string, ip string, path string, status int) string {
	return fmt.Sprintf(`{"client_ip":%q,"timestamp":%q,"method":"GET","path":%q,"protocol":"HTTP/1.1","status":"%d","bytes":"100","host":%q,"referrer":"","user_agent":"curl/8.5.0","remote_user":"","request_time":"0.250","upstream_time":"","type":"host-http","upstream":"127.0.0.1"}`+"\n",
		ip, at.Format("2006-01-02T15:04:05.000-07:00"), path, status, host)
}

func writeFile(t *testing.T, folder string, name string, content string) {
	t.Helper()
	f, err := os.Create(filepath.Join(folder, name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if strings.HasSuffix(name, ".gz") {
		gz := gzip.NewWriter(f)
		defer func() { _ = gz.Close() }()
		_, err = gz.Write([]byte(content))
	} else {
		_, err = f.WriteString(content)
	}
	if err != nil {
		t.Fatal(err)
	}
}

var day = time.Date(2026, 12, 20, 12, 0, 0, 0, time.Local)

// newTestLog has three files with 10 entries each: /0 to /29, a minute apart within a file and
// a day between the files
func newTestLog(t *testing.T) *Log {
	t.Helper()
	folder := t.TempDir()
	for i, name := range []string{"access.20261221-000000.log.gz", "access.20261222-000000.log", "access.log"} {
		var content strings.Builder
		for n := range 10 {
			number := i*10 + n
			host, status := "app.example.com", 200
			if number%3 == 0 {
				host, status = "old.example.com", 404
			}
			content.WriteString(entryLine(day.AddDate(0, 0, i).Add(time.Duration(n)*time.Minute), host, fmt.Sprintf("203.0.113.%d", number%4), fmt.Sprintf("/%d", number), status))
		}
		writeFile(t, folder, name, content.String())
	}
	// Files that are not part of the access log
	writeFile(t, folder, "zr_2026-12.log", "[2026-12-20 10:11:12.000000] [router:host-http]\n")
	writeFile(t, folder, "system.log", `{"timestamp":"2026-12-20T10:00:00.000+01:00","level":"info","source":"a","message":"b","error":""}`+"\n")
	return &Log{Folder: folder}
}

func paths(r *Result) string {
	p := []string{}
	for _, e := range r.Entries {
		p = append(p, e.Path)
	}
	return strings.Join(p, " ")
}

func TestQuery(t *testing.T) {
	l := newTestLog(t)
	for _, test := range []struct {
		name  string
		query Query
		want  string
		total int
	}{
		{"newest first, over all files", Query{Page: 1, PageSize: 12}, "/29 /28 /27 /26 /25 /24 /23 /22 /21 /20 /19 /18", 30},
		{"last page", Query{Page: 3, PageSize: 12}, "/5 /4 /3 /2 /1 /0", 30},
		{"after the last page", Query{Page: 4, PageSize: 12}, "", 30},
		{"oldest first", Query{Page: 1, PageSize: 3, Ascending: true}, "/0 /1 /2", 30},
		{"one file", Query{File: "access.20261221-000000.log.gz", Page: 1, PageSize: 2}, "/9 /8", 10},
		{"site", Query{Page: 1, PageSize: 3, Filter: Filter{Origin: "OLD."}}, "/27 /24 /21", 10},
		{"status", Query{Page: 1, PageSize: 2, Filter: Filter{Status: "404"}}, "/27 /24", 10},
		{"status class", Query{Page: 1, PageSize: 2, Filter: Filter{Status: "2xx"}}, "/29 /28", 20},
		{"client", Query{Page: 1, PageSize: 2, Filter: Filter{IP: "113.3"}}, "/27 /23", 7},
		{"method", Query{Page: 1, PageSize: 2, Filter: Filter{Method: "POST"}}, "", 0},
		{"sorted by status, newest first within one", Query{Page: 1, PageSize: 3, SortField: "status_code"}, "/27 /24 /21", 30},
		{"time, end not included", Query{Page: 1, PageSize: 5, Filter: Filter{Start: day.AddDate(0, 0, 1).Add(8 * time.Minute), End: day.AddDate(0, 0, 2).Add(2 * time.Minute)}}, "/21 /20 /19 /18", 4},
	} {
		result, err := l.Query(test.query)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if got := paths(result); got != test.want || result.Total != test.total || result.Truncated {
			t.Errorf("%s: got %q, total %d, truncated %t, want %q, total %d", test.name, got, result.Total, result.Truncated, test.want, test.total)
		}
	}
}

func TestQueryRefuses(t *testing.T) {
	l := newTestLog(t)
	for _, q := range []Query{
		{Page: 0, PageSize: 10},
		{Page: -1, PageSize: 10},
		{Page: 1, PageSize: 0},
		{Page: 1, PageSize: maxPageSize + 1},
		{Page: 1 << 62, PageSize: 10},
		{Page: 1, PageSize: 10, SortField: "nothing"},
	} {
		if _, err := l.Query(q); err == nil {
			t.Errorf("%+v is accepted", q)
		}
	}
	for _, name := range []string{"zr_2026-12.log", "system.log", "../access.log", "/etc/passwd", "access.log/", "access"} {
		if _, err := l.Query(Query{File: name, Page: 1, PageSize: 10}); !errors.Is(err, ErrUnknownFile) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// More entries than are kept while reading must give the same page as all of them
func TestQueryKeepsBest(t *testing.T) {
	folder := t.TempDir()
	var content strings.Builder
	const count = 5000
	for i := range count {
		content.WriteString(entryLine(day.Add(time.Duration(i)*time.Second), "a", "203.0.113.1", fmt.Sprintf("/%05d", i*7919%count), 200))
	}
	writeFile(t, folder, "access.log", content.String())
	l := &Log{Folder: folder}
	for _, ascending := range []bool{true, false} {
		result, err := l.Query(Query{Page: 2, PageSize: 3, SortField: "path", Ascending: ascending})
		want := "/04996 /04995 /04994"
		if ascending {
			want = "/00003 /00004 /00005"
		}
		if err != nil || paths(result) != want || result.Total != count {
			t.Errorf("ascending %t: got %v, %v", ascending, result, err)
		}
	}
}

func TestReadLimit(t *testing.T) {
	l := newTestLog(t)
	size := int64(len(entryLine(day, "app.example.com", "203.0.113.1", "/11", 200)))
	l.MaxBytes = 5*size + size/2
	result, err := l.Query(Query{Page: 1, PageSize: 50})
	if err != nil || !result.Truncated || paths(result) != "/29 /28 /27 /26 /25" || result.Skipped != 0 {
		t.Errorf("got %v, %v", result, err)
	}
	l.MaxBytes = 25 * size // Ends in the compressed file
	result, err = l.Query(Query{Page: 1, PageSize: 50})
	if err != nil || !result.Truncated || result.Total < 20 || result.Total >= 30 {
		t.Errorf("got %v, %v", result, err)
	}
}

func TestUnusualLines(t *testing.T) {
	folder := t.TempDir()
	writeFile(t, folder, "access.log", strings.Join([]string{
		`{"timestamp":"2026-12-20T10:00:00Z","method":"GET","path":"/numbers","status":404,"bytes":12,"request_time":0.5,"new_field":{"a":1}}`,
		`not json`,
		``,
		`{"timestamp":"yesterday","method":"GET"}`,
		`{"timestamp":"2026-12-20T10:00:00Z","method":"GET","path":"/` + strings.Repeat("x", maxLineSize*2) + `"}`,
		`{"timestamp":"2026-12-20T10:00:01Z","method":"GET","path":"/after"}`,
		`{"timestamp":"2026-12-20T10:00:02Z","method":"GET","path":"/half`,
	}, "\n"))
	result, err := (&Log{Folder: folder}).Query(Query{Page: 1, PageSize: 10})
	if err != nil || paths(result) != "/after /numbers" || result.Skipped != 4 {
		t.Fatalf("got %v, %v", result, err)
	}
	if e := result.Entries[1]; e.StatusCode != 404 || e.Bytes != 12 || e.RequestTime != 0.5 {
		t.Errorf("got %+v", e)
	}
}

func TestSites(t *testing.T) {
	l := newTestLog(t)
	result, err := l.Sites("", Filter{})
	if err != nil || len(result.Sites) != 2 {
		t.Fatalf("got %v, %v", result, err)
	}
	app, old := result.Sites[0], result.Sites[1]
	if app.Host != "app.example.com" || app.Requests != 20 || app.ClientErrors != 0 || app.Bytes != 2000 || app.Clients != 4 || app.AverageTime != 0.25 {
		t.Errorf("got %+v", app)
	}
	if old.Host != "old.example.com" || old.Requests != 10 || old.ClientErrors != 10 {
		t.Errorf("got %+v", old)
	}
}

func TestSitesLimit(t *testing.T) {
	folder := t.TempDir()
	var content strings.Builder
	for i := range maxSites + 50 {
		content.WriteString(entryLine(day, fmt.Sprintf("%d.example.com", i), "203.0.113.1", "/", 404))
	}
	writeFile(t, folder, "access.log", content.String())
	result, err := (&Log{Folder: folder}).Sites("", Filter{})
	if err != nil || len(result.Sites) != maxSites+1 || result.Sites[0].Host != otherSites || result.Sites[0].Requests != 50 {
		t.Errorf("got %d sites, first %+v, %v", len(result.Sites), result.Sites[0], err)
	}
}

func TestFilesWhileCompressing(t *testing.T) {
	l := newTestLog(t)
	writeFile(t, l.Folder, "access.20261222-000000.log.gz", "half")
	result, err := l.Query(Query{Page: 1, PageSize: 1})
	if err != nil || result.Total != 30 {
		t.Errorf("got %v, %v", result, err)
	}
}

func TestHandlers(t *testing.T) {
	l := newTestLog(t)
	get := func(query url.Values) map[string]any {
		recorder := httptest.NewRecorder()
		l.HandleEntries(recorder, httptest.NewRequest("GET", "/api/log/entries?"+query.Encode(), nil))
		var result map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
			t.Fatalf("%v: %s", err, recorder.Body)
		}
		return result
	}
	result := get(url.Values{"time_start": {"2026-12-22 12:00:00"}, "time_end": {"2026-12-22 12:03:00"}})
	if result["total"] != 4.0 { // The last second is included
		t.Errorf("got %v", result)
	}
	for _, query := range []url.Values{{"time_start": {"today"}}, {"page": {"x"}}, {"pageSize": {"0"}}, {"file": {"../x"}}} {
		if get(query)["error"] == nil {
			t.Errorf("%v is accepted", query)
		}
	}
	empty := &Log{Folder: t.TempDir()}
	recorder := httptest.NewRecorder()
	empty.HandleEntries(recorder, httptest.NewRequest("GET", "/api/log/entries", nil))
	if !strings.Contains(recorder.Body.String(), `"entries":[]`) {
		t.Errorf("got %s", recorder.Body)
	}
}
