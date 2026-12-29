package dpcore

import (
	"context"
	"net"
	"testing"
)

// An upstream may close its connection at any time (keep-alive timeout,
// "Connection: close"), and the transport then dials a new one for the same
// client connection. The closed ones must not pile up for as long as the
// client connection lives.
func TestConnPinsForgetClosedUpstreamConnections(t *testing.T) {
	pins := &connPins{}
	dial := pins.trackDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		uc, _ := net.Pipe()
		return uc, nil
	})

	for i := 0; i < 3; i++ {
		uc, err := dial(context.Background(), "tcp", "upstream:80")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = uc.Close()
	}
	if _, err := dial(context.Background(), "tcp", "upstream:80"); err != nil {
		t.Fatalf("dial: %v", err)
	}

	if n := len(pins.upstreams); n != 1 {
		t.Fatalf("tracking %d upstream connections, want only the open one", n)
	}
}
