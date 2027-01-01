package dynamicproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestUpstreamErrorResponse(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	tests := []struct {
		name            string
		proxyStatusCode int
		err             error
		wantAction      errorpage.Action
		want            int
	}{
		{"connection refused", http.StatusBadGateway, refused, errorpage.ActionUpstreamUnreachable, http.StatusBadGateway},
		{"wrapped connection refused", http.StatusBadGateway, fmt.Errorf("proxy: %w", refused), errorpage.ActionUpstreamUnreachable, http.StatusBadGateway},
		{"dial or response header timeout", http.StatusBadGateway, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutError{}}, errorpage.ActionUpstreamTimeout, http.StatusGatewayTimeout},
		{"wrapped timeout", http.StatusBadGateway, fmt.Errorf("proxy: %w", timeoutError{}), errorpage.ActionUpstreamTimeout, http.StatusGatewayTimeout},
		{"context deadline", http.StatusBadGateway, context.DeadlineExceeded, errorpage.ActionUpstreamTimeout, http.StatusGatewayTimeout},
		{"tunnel deadline reported by dpcore", http.StatusGatewayTimeout, errors.New("set deadline failed"), errorpage.ActionUpstreamTimeout, http.StatusGatewayTimeout},
		{"other proxy errors keep the legacy code", http.StatusInternalServerError, errors.New("hijack failed"), errorpage.ActionProxyError, 521},
		{"invalid upgrade keeps the legacy code", http.StatusBadRequest, errors.New("client requested an invalid upgrade protocol"), errorpage.ActionProxyError, 521},
	}
	for _, tt := range tests {
		gotAction, got := upstreamErrorResponse(tt.proxyStatusCode, tt.err)
		if gotAction != tt.wantAction || got != tt.want {
			t.Errorf("%s: got %s/%d, want %s/%d", tt.name, gotAction, got, tt.wantAction, tt.want)
		}
	}
}
