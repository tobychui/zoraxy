package retention

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbinc"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/statistic"
)

func newTestOptions(t *testing.T, backend dbinc.BackendType) *Options {
	t.Helper()
	dir := t.TempDir()
	db, err := database.NewDatabase(filepath.Join(dir, "sys.db"), backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	collector, err := statistic.NewStatisticCollector(statistic.CollectorOption{Database: db})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(collector.Close)
	l, err := logger.NewLogger("zr", filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return &Options{
		ConfigFile: filepath.Join(dir, "conf", "data_retention.json"),
		Statistics: collector,
		Logger:     l,
	}
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout while waiting for: " + what)
}

func statisticDays(t *testing.T, options *Options) []string {
	t.Helper()
	keys, err := options.Statistics.Option.Database.ListKeys("stats")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(keys)
	return keys
}

func TestPolicyRequiresDisclaimer(t *testing.T) {
	options := newTestOptions(t, dbinc.BackendBoltDB)
	m := NewManager(options)
	defer m.Close()

	if policy := m.GetPolicy(); policy != (Policy{}) {
		t.Fatalf("expected everything to be off by default, got %+v", policy)
	}
	if err := m.SetPolicy(Policy{Enabled: true, LogRetentionDays: 30}); err == nil {
		t.Fatal("policy was enabled without accepting the disclaimer")
	}
	if _, err := os.Stat(options.ConfigFile); !os.IsNotExist(err) {
		t.Fatal("rejected policy was written to the config file")
	}

	if err := m.SetPolicy(Policy{Enabled: true, LogRetentionDays: 30, DisclaimerAccepted: true, DisclaimerAcceptedAt: "client value"}); err != nil {
		t.Fatal(err)
	}
	acceptedAt := m.GetPolicy().DisclaimerAcceptedAt
	if _, err := time.Parse(time.RFC3339, acceptedAt); err != nil {
		t.Fatalf("acceptance time must be set by the server: %v", err)
	}

	// The acceptance stays on record after the policy is turned off
	if err := m.SetPolicy(Policy{}); err != nil {
		t.Fatal(err)
	}
	if policy := m.GetPolicy(); policy.Enabled || !policy.DisclaimerAccepted || policy.DisclaimerAcceptedAt != acceptedAt {
		t.Fatalf("unexpected policy: %+v", policy)
	}
}

func TestPolicyValidation(t *testing.T) {
	for name, policy := range map[string]Policy{
		"negative days": {StatisticsRetentionDays: -1},
		"too many days": {LogRetentionDays: MaxRetentionDays + 1},
		"no effect":     {Enabled: true, DisclaimerAccepted: true},
	} {
		if err := policy.validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPolicyIsRestoredOnStartup(t *testing.T) {
	options := newTestOptions(t, dbinc.BackendBoltDB)
	m := NewManager(options)
	if err := m.SetPolicy(Policy{Enabled: true, StatisticsRetentionDays: 7, LogRetentionDays: 14, AnonymizeIP: true, StripRefererQuery: true, DisclaimerAccepted: true}); err != nil {
		t.Fatal(err)
	}
	want := m.GetPolicy()
	m.Close()

	m = NewManager(options)
	defer m.Close()
	if got := m.GetPolicy(); got != want {
		t.Fatalf("expected %+v, got %+v", want, got)
	}

	// The restored privacy options have to be active
	options.Statistics.RecordRequest(statistic.RequestInfo{
		IpAddr:     "203.0.113.77",
		Referer:    "https://example.com/quarantine?token=secret#fragment",
		RequestURL: "example.com/",
		StatusCode: 200,
	})
	waitFor(t, "recorded request", func() bool {
		return len(options.Statistics.GetExportSummary().RequestURL) > 0
	})
	summary := options.Statistics.GetExportSummary()
	if !reflect.DeepEqual(summary.RequestClientIp, map[string]int{"203.0.113.0": 1}) {
		t.Errorf("unexpected client IPs: %v", summary.RequestClientIp)
	}
	if !reflect.DeepEqual(summary.Referer, map[string]int{"https://example.com/quarantine": 1}) {
		t.Errorf("unexpected referers: %v", summary.Referer)
	}
}

func TestInvalidConfigFileIsNotApplied(t *testing.T) {
	for name, content := range map[string]string{
		"broken":       `{"enabled": true, "statisticsRetentionDays": 1`,
		"not accepted": `{"enabled": true, "statisticsRetentionDays": 1}`,
	} {
		options := newTestOptions(t, dbinc.BackendBoltDB)
		if err := os.MkdirAll(filepath.Dir(options.ConfigFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(options.ConfigFile, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		m := NewManager(options)
		if m.GetPolicy().Enabled {
			t.Errorf("%s: policy must not be enabled", name)
		}
		m.Close()
		if after, _ := os.ReadFile(options.ConfigFile); string(after) != content {
			t.Errorf("%s: config file was overwritten: %s", name, after)
		}
	}
}

func TestCleanupKeepsConfiguredDays(t *testing.T) {
	for _, backend := range []dbinc.BackendType{dbinc.BackendBoltDB, dbinc.BackendLevelDB} {
		t.Run(backend.String(), func(t *testing.T) {
			options := newTestOptions(t, backend)
			db := options.Statistics.Option.Database
			now := time.Now()
			dayKey := func(daysAgo int) string {
				return time.Date(now.Year(), now.Month(), now.Day()-daysAgo, 0, 0, 0, 0, time.Local).Format("2006_01_02")
			}
			for _, daysAgo := range []int{1, 2, 3, 400} {
				if err := db.Write("stats", dayKey(daysAgo), statistic.DailySummaryExport{TotalRequest: 1}); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Write("stats", "not_a_day", "value"); err != nil {
				t.Fatal(err)
			}

			m := NewManager(options)
			defer m.Close()
			if got := len(statisticDays(t, options)); got != 5 {
				t.Fatalf("data was removed before a policy is set, %d entries left", got)
			}

			// 3 days: today and the two days before
			if err := m.SetPolicy(Policy{Enabled: true, StatisticsRetentionDays: 3, DisclaimerAccepted: true}); err != nil {
				t.Fatal(err)
			}
			want := []string{dayKey(2), dayKey(1), dayKey(0), "not_a_day"}
			waitFor(t, "cleanup after the policy was set", func() bool {
				return reflect.DeepEqual(statisticDays(t, options), want)
			})
		})
	}
}

func TestCleanupRunsOncePerDay(t *testing.T) {
	options := newTestOptions(t, dbinc.BackendBoltDB)
	db := options.Statistics.Option.Database
	// The cleanup routine is not started, so that the current time can be set
	m := &Manager{options: options, policy: Policy{Enabled: true, StatisticsRetentionDays: 1, LogRetentionDays: 1, DisclaimerAccepted: true}}
	noon := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.Local)
	addExpired := func() {
		t.Helper()
		if err := db.Write("stats", "2026_02_28", statistic.DailySummaryExport{}); err != nil {
			t.Fatal(err)
		}
	}

	addExpired()
	m.cleanup(context.Background(), noon)
	if db.KeyExists("stats", "2026_02_28") {
		t.Fatal("expired statistics were not removed")
	}

	addExpired()
	m.cleanup(context.Background(), noon.Add(time.Hour))
	if !db.KeyExists("stats", "2026_02_28") {
		t.Fatal("cleanup ran twice on the same day")
	}
	m.cleanup(context.Background(), noon.Add(12*time.Hour))
	if db.KeyExists("stats", "2026_02_28") {
		t.Fatal("cleanup did not run on the next day")
	}

	// A cleanup that did not complete has to be repeated
	addExpired()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	m.cleanup(canceled, noon.AddDate(0, 0, 2))
	m.cleanup(context.Background(), noon.AddDate(0, 0, 2))
	if db.KeyExists("stats", "2026_02_28") {
		t.Fatal("interrupted cleanup was not repeated")
	}
}

func TestFirstKeptDay(t *testing.T) {
	now := time.Date(2026, time.March, 1, 23, 59, 0, 0, time.Local)
	for days, want := range map[int]string{1: "2026-03-01", 2: "2026-02-28", 30: "2026-01-31", 366: "2025-03-01"} {
		if got := firstKeptDay(now, days).Format(time.DateOnly); got != want {
			t.Errorf("%d days: expected %s, got %s", days, want, got)
		}
	}
}

func TestHandlePolicy(t *testing.T) {
	m := NewManager(newTestOptions(t, dbinc.BackendBoltDB))
	defer m.Close()
	request := func(method string, body string) string {
		w := httptest.NewRecorder()
		m.HandlePolicy(w, httptest.NewRequest(method, "/api/logger/retention", strings.NewReader(body)))
		return w.Body.String()
	}

	for _, body := range []string{"", "not json", `{"enabled": true, "logRetentionDays": 30}`} {
		if got := request(http.MethodPost, body); !strings.Contains(got, "error") {
			t.Errorf("POST %q: expected an error, got %s", body, got)
		}
	}
	if got := request(http.MethodPost, `{"enabled": true, "logRetentionDays": 30, "disclaimerAccepted": true}`); strings.Contains(got, "error") {
		t.Fatalf("valid policy was rejected: %s", got)
	}
	var policy Policy
	if err := json.Unmarshal([]byte(request(http.MethodGet, "")), &policy); err != nil {
		t.Fatal(err)
	}
	if !policy.Enabled || policy.LogRetentionDays != 30 || !policy.DisclaimerAccepted {
		t.Errorf("unexpected policy: %+v", policy)
	}
}
