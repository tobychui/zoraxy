package plugins

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// Requests are handled in parallel: the sniff call must not write to the
// shared plugin spec (run with -race), and paths keep working unnormalized.
func TestHandleDynamicRoute_ParallelRequestsLeaveTheSpecAlone(t *testing.T) {
	var sniffs atomic.Int64
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		sniffs.Add(1)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniff, p.Spec.DynamicCaptureIngress = "sniff/", "ingress/"
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				h, d := p.HandleDynamicRoute(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
				if h || d != nil {
					t.Errorf("a skipped request must fall through, got handled=%v denial=%v", h, d)
				}
			}
		}()
	}
	wg.Wait()
	if n := sniffs.Load(); n != 160 {
		t.Fatalf("want 160 sniff calls on /sniff/, got %d", n)
	}
	if p.Spec.DynamicCaptureSniff != "sniff/" || p.Spec.DynamicCaptureIngress != "ingress/" {
		t.Fatalf("the spec was rewritten: %q %q", p.Spec.DynamicCaptureSniff, p.Spec.DynamicCaptureIngress)
	}
}
