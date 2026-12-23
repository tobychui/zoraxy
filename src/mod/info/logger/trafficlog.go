package logger

/*
	Traffic Log

	This script log the traffic of HTTP requests

*/
import (
	"net/http"
	"strconv"
	"time"
)

// Log HTTP request. Note that this must run in go routine to prevent any blocking
// in reverse proxy router.
//
// clientIP must be resolved by the caller (e.g. via the access rule / trusted proxy
// aware resolver) instead of being derived here, so that untrusted proxy headers
// (X-Forwarded-For, X-Real-IP, etc.) cannot be used to spoof the logged source IP.
func (l *Logger) LogHTTPRequest(r *http.Request, reqclass string, statusCode int, downstreamHostname string, upstreamHostname string, clientIP string) {
	markLogged(r, reqclass, statusCode, upstreamHostname, clientIP)
	if l.isTextLogOff() {
		return
	}
	go func() {
		l.ValidateAndUpdateLogFilepath()
		if l.logger == nil || l.file == nil {
			// logger is not initiated. Do not log http request
			return
		}
		requestURI := r.RequestURI
		statusCodeString := strconv.Itoa(statusCode)

		// Pretty print for debugging
		// fmt.Printf("------------\nRequest URL: %s (class: %s) \nUpstream Hostname: %s\nDownstream Hostname: %s\nStatus Code: %s\n", r.URL, reqclass, upstreamHostname, downstreamHostname, statusCodeString)
		l.logger.Println("[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [router:" + toSingleLine(reqclass) + "] [origin:" + toSingleLine(downstreamHostname) + "] [client: " + toSingleLine(clientIP) + "] [useragent: " + toSingleLine(r.UserAgent()) + "] " + toSingleLine(r.Method) + " " + toSingleLine(requestURI) + " " + statusCodeString)
	}()
}
