package netutils

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// connErrors returns the errors a real socket gives when used after closing it,
// after the peer reset it and after its deadline has passed
func connErrors(t *testing.T) (closed, reset, timeout error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(-time.Second))
	_, timeout = conn.Read(make([]byte, 1))

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = peer.(*net.TCPConn).SetLinger(0) // Close with RST instead of FIN
	_ = peer.Close()
	_, reset = conn.Read(make([]byte, 1))

	_ = conn.Close()
	return conn.Close(), reset, timeout
}

func TestConnErrorClassification(t *testing.T) {
	closed, reset, timeout := connErrors(t)
	tests := []struct {
		name        string
		err         error
		wantClosed  bool
		wantTimeout bool
	}{
		{"nil", nil, false, false},
		{"closed twice", closed, true, false},
		{"reset by peer", reset, true, false},
		{"wrapped", fmt.Errorf("tls: failed to send closeNotify alert: %w", reset), true, false},
		{"broken pipe", &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)}, true, false},
		{"deadline passed", timeout, false, true},
		{"connection refused", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, false, false},
		{"truncated body", io.ErrUnexpectedEOF, false, false},
		{"other", errors.New("disk full"), false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsConnClosedError(tt.err); got != tt.wantClosed {
				t.Errorf("IsConnClosedError(%v) = %v, want %v", tt.err, got, tt.wantClosed)
			}
			if got := IsTimeoutError(tt.err); got != tt.wantTimeout {
				t.Errorf("IsTimeoutError(%v) = %v, want %v", tt.err, got, tt.wantTimeout)
			}
		})
	}
}
