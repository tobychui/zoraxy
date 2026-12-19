package statistic

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbinc"
)

func TestHandleTodayStatLoadWhileRecording(t *testing.T) {
	for _, fast := range []bool{true, false} {
		for _, succ := range []bool{true, false} {
			t.Run(fmt.Sprintf("fast=%t/success=%t", fast, succ), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := &Collector{DailySummary: NewDailySummary(), incr: newIncrFn(0)}
					r := httptest.NewRequest("GET", fmt.Sprintf("/api/stats/summary?fast=%t", fast), nil)
					c.RecordRequest(RequestInfo{Succ: succ, ForwardType: "test"})
					c.HandleTodayStatLoad(httptest.NewRecorder(), r)

					synctest.Wait()
					w := httptest.NewRecorder()
					c.HandleTodayStatLoad(w, r)
					var got DailySummaryExport
					if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
						t.Fatal(err)
					}
					if got.TotalRequest != 1 || (succ && (got.ValidRequest != 1 || got.ErrorRequest != 0)) ||
						(!succ && (got.ValidRequest != 0 || got.ErrorRequest != 1)) {
						t.Fatalf("unexpected request counts: total=%d valid=%d errors=%d", got.TotalRequest, got.ValidRequest, got.ErrorRequest)
					}
					if (fast && got.ForwardTypes != nil) || (!fast && got.ForwardTypes["test"] != 1) {
						t.Fatalf("unexpected forward types: %v", got.ForwardTypes)
					}
				})
			})
		}
	}
}

func TestDailySummaryDuringReset(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := &Collector{DailySummary: NewDailySummary()}
			go c.ResetSummaryOfDay()
			if c.GetCurrentDailySummary() == nil {
				t.Fatal("expected a daily summary during reset")
			}
		})
	})
	t.Run("record", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := &Collector{DailySummary: NewDailySummary(), incr: newIncrFn(0)}
			go c.ResetSummaryOfDay()
			c.RecordRequest(RequestInfo{Succ: true})
		})
	})
}

type blockingSummaryBackend struct {
	dbinc.Backend
	writing chan struct{}
	release chan struct{}
}

func (b blockingSummaryBackend) Write(string, string, interface{}) error {
	select {
	case b.writing <- struct{}{}:
	default:
	}
	<-b.release
	return nil
}

func TestReadDailySummaryDuringSave(t *testing.T) {
	if runtime.GOARCH == "mipsle" || runtime.GOARCH == "riscv64" {
		t.Skip("filesystem database does not use a pluggable backend")
	}
	backend := blockingSummaryBackend{writing: make(chan struct{}, 1), release: make(chan struct{})}
	c := &Collector{
		DailySummary: NewDailySummary(),
		Option:       &CollectorOption{Database: &database.Database{Backend: backend}},
		summaryKey:   summaryKeyOf(time.Now()),
	}
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		c.SaveSummaryOfDay()
	}()
	t.Cleanup(func() {
		close(backend.release)
		select {
		case <-saved:
		case <-time.After(2 * time.Second):
			t.Error("save did not finish during cleanup")
		}
	})
	select {
	case <-backend.writing:
	case <-time.After(2 * time.Second):
		t.Fatal("save did not reach the database write")
	}

	read := make(chan struct{})
	go func() {
		defer close(read)
		c.HandleTodayStatLoad(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/stats/summary?fast=true", nil))
	}()
	select {
	case <-read:
	case <-time.After(2 * time.Second):
		t.Fatal("reading the current summary blocked on the database write")
	}
}
