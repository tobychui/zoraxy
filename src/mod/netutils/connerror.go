package netutils

import (
	"errors"
	"net"
	"runtime"
	"syscall"
)

const (
	winsockConnAborted = syscall.Errno(10053) // WSAECONNABORTED
	winsockConnReset   = syscall.Errno(10054) // WSAECONNRESET
)

// IsConnClosedError reports whether err only means that the connection is already gone, either
// closed earlier by this process or dropped by the peer. Tearing down a proxied connection runs
// into this all the time, as both directions close both ends and either peer may leave first.
func IsConnClosedError(err error) bool {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	if runtime.GOOS == "windows" {
		// Sockets on Windows return Winsock codes, which do not match the syscall.E* values
		return errors.Is(err, winsockConnAborted) || errors.Is(err, winsockConnReset)
	}
	return false
}

// IsTimeoutError reports whether err was caused by a deadline that has passed
func IsTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
